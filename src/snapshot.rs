//! Map reviewed product pins and local GitHub release snapshots to the public v2 schema.
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use birch_feed::{
    CATALOG_ID, Catalog, Channel, Download, Installer, InstallerKind, Platform, Product, Release,
    SCHEMA, Version,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

// Independent limits on metadata and on each local installer.
const MAX_INPUT: u64 = 4 * 1024 * 1024;
const MAX_INSTALLER: u64 = 1024 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    schema: u32,
    products: Vec<Definition>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    id: String,
    name: String,
    repository: String,
    releases: Vec<Pin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    version: Version,
    sums_sha256: String,
}

// Accept the extra fields in a GitHub release API response. No URLs are taken on trust.
#[derive(Deserialize)]
struct Metadata {
    tag_name: String,
    html_url: String,
    draft: bool,
    prerelease: bool,
    published_at: Option<String>,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    size: u64,
}

pub(crate) fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>> {
    ensure!(
        path.symlink_metadata()?.is_file(),
        "expected a regular file: {}",
        path.display()
    );
    let mut buf = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut buf)?;
    ensure!(
        buf.len() as u64 <= limit,
        "file too large: {}",
        path.display()
    );
    Ok(buf)
}

fn snapshot_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = read_limited(path, MAX_INPUT).with_context(|| path.display().to_string())?;
    serde_json::from_slice(&bytes).with_context(|| format!("invalid JSON in {}", path.display()))
}

fn valid_component(text: &str) -> bool {
    !text.is_empty()
        && text != "."
        && text != ".."
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-+".contains(&c))
}

fn validate_source(product: &Definition) -> Result<()> {
    let id = &product.id;
    ensure!(
        id != CATALOG_ID
            && id.len() <= 48
            && id.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && id
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
        "invalid product id: {id}"
    );
    ensure!(!product.name.trim().is_empty(), "missing product name");
    let (owner, repo) = product
        .repository
        .split_once('/')
        .context("expected GitHub owner/repo")?;
    ensure!(
        valid_component(owner) && valid_component(repo) && !product.repository.contains('+'),
        "invalid GitHub repository"
    );
    Ok(())
}

/// The sums file is independently pinned in the reviewed registry. A release snapshot cannot
/// replace an installer and supply a new matching digest without changing the pin.
fn read_sums(text: &str) -> Result<BTreeMap<String, String>> {
    let mut entries = BTreeMap::new();
    for line in text.lines().filter(|s| !s.is_empty()) {
        let (hash, rest) = line.split_once(' ').context("invalid SHA256SUMS line")?;
        let file = rest
            .strip_prefix([' ', '*'])
            .context("missing SHA256SUMS separator")?;
        ensure!(
            valid_component(file)
                && hash.len() == 64
                && hash.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid SHA256SUMS entry"
        );
        ensure!(
            entries
                .insert(file.to_owned(), hash.to_ascii_lowercase())
                .is_none(),
            "duplicate SHA256SUMS entry: {file}"
        );
    }
    Ok(entries)
}

fn classify(suffix: &str, channel: Channel) -> Result<(Platform, InstallerKind)> {
    use InstallerKind::*;
    use Platform::*;
    let pair = match suffix {
        "windows-x64-setup.exe" => (WindowsX64, Setup),
        "windows-arm64-setup.exe" => (WindowsArm64, Setup),
        "windows-x64.msi" if channel == Channel::Stable => (WindowsX64, Msi),
        "windows-x64.zip" => (WindowsX64, Zip),
        "windows-arm64.zip" => (WindowsArm64, Zip),
        "linux-x64.zip" => (LinuxX64, Zip),
        "linux-arm64.zip" => (LinuxArm64, Zip),
        "macos.dmg" => (Macos, Dmg),
        "macos.pkg" => (Macos, Pkg),
        "macos-x64.dmg" => (MacosX64, Dmg),
        "macos-x64.pkg" => (MacosX64, Pkg),
        "macos-arm64.dmg" => (MacosArm64, Dmg),
        "macos-arm64.pkg" => (MacosArm64, Pkg),
        _ => bail!("unsupported installer or release channel: {suffix}"),
    };
    Ok(pair)
}

fn installer_name(name: &str) -> bool {
    [".exe", ".zip", ".msi", ".dmg", ".pkg"]
        .iter()
        .any(|ext| name.ends_with(ext))
}

fn load_release(root: &Path, product: &Definition, pin: &Pin, timestamp: u64) -> Result<Release> {
    let version = &pin.version;
    let tag = format!("v{version}");
    let prefix = format!("{}-{version}-", product.id);
    let base = format!("https://github.com/{}/releases", product.repository);
    let mut dir = root.to_path_buf();
    for component in ["artifacts", &product.id, &tag] {
        dir.push(component);
        ensure!(
            dir.symlink_metadata()?.is_dir() && dir.canonicalize()?.starts_with(root),
            "expected a directory inside the snapshot: {}",
            dir.display()
        );
    }
    let metadata: Metadata = snapshot_json(&dir.join("release.json"))?;
    let page = format!("{base}/tag/{tag}");
    let channel = Channel::of(version);
    ensure!(
        metadata.tag_name == tag && metadata.html_url == page,
        "wrong release tag or source"
    );
    ensure!(
        !metadata.draft && metadata.prerelease == (channel != Channel::Stable),
        "draft or mismatched release channel"
    );
    let published: jiff::Timestamp = metadata
        .published_at
        .context("unpublished release")?
        .parse()?;
    ensure!(
        published.as_second() > 0 && published.as_second() as u64 <= timestamp,
        "release published after catalog timestamp"
    );

    let mut assets = BTreeMap::new();
    for asset in metadata.assets {
        let file = asset.name.as_str();
        ensure!(
            valid_component(file)
                && asset.browser_download_url == format!("{base}/download/{tag}/{file}"),
            "unexpected asset name or source: {file}"
        );
        ensure!(
            assets.insert(asset.name.clone(), asset).is_none(),
            "duplicate release asset"
        );
    }
    let sums_file = format!("{prefix}SHA256SUMS.txt");
    let declared = assets
        .get(&sums_file)
        .context("missing release SHA256SUMS asset")?;
    let bytes = read_limited(&dir.join(&sums_file), MAX_INPUT)?;
    ensure!(
        declared.size == bytes.len() as u64
            && pin.sums_sha256 == hex::encode(Sha256::digest(&bytes)),
        "SHA256SUMS does not match the reviewed pin or declared size"
    );
    let sums = read_sums(std::str::from_utf8(&bytes)?)?;
    for name in sums.keys().filter(|file| installer_name(file)) {
        ensure!(
            assets.contains_key(name),
            "installer missing from release metadata: {name}"
        );
    }
    let mut installers = Vec::new();
    for (file, asset) in assets {
        // Update packages and ancillary files are never entries in the installer catalog.
        if !installer_name(&file) {
            continue;
        }
        let suffix = file
            .strip_prefix(&prefix)
            .context("installer product or version mismatch")?;
        let (platform, kind) = classify(suffix, channel)?;
        let sha256 = sums
            .get(&file)
            .context("installer absent from SHA256SUMS")?
            .clone();
        let path = dir.join(&file);
        let meta =
            fs::symlink_metadata(&path).with_context(|| format!("missing installer: {file}"))?;
        ensure!(
            meta.is_file() && path.canonicalize()?.starts_with(root) && meta.len() == asset.size,
            "invalid installer path or size: {file}"
        );
        let download = Download {
            platform,
            file,
            url: asset.browser_download_url,
            size: asset.size,
            sha256,
        };
        download.allowed_url(&["github.com"])?;
        download
            .verify(File::open(&path)?, MAX_INSTALLER)
            .with_context(|| format!("installer verification failed: {}", download.file))?;
        installers.push(Installer { kind, download });
    }
    ensure!(!installers.is_empty(), "pinned release has no installers");
    Ok(Release {
        version: version.clone(),
        channel,
        page,
        installers,
    })
}

pub(crate) fn assemble(root: &Path, timestamp: u64, expires: u64) -> Result<Catalog> {
    ensure!(
        timestamp > 0 && timestamp < expires && expires <= i64::MAX as u64,
        "invalid catalog validity interval"
    );
    let root = root.canonicalize().context("cannot open snapshot")?;
    let definitions = definitions(&root)?;
    let mut products = Vec::new();
    for product in definitions.products {
        let releases = product
            .releases
            .iter()
            .map(|pin| {
                load_release(&root, &product, pin, timestamp)
                    .with_context(|| format!("{} {}", product.id, pin.version))
            })
            .collect::<Result<Vec<_>>>()?;
        products.push(Product {
            id: product.id,
            name: product.name,
            releases,
        });
    }
    Ok(Catalog {
        schema: SCHEMA,
        product: CATALOG_ID.to_owned(),
        timestamp,
        expires,
        products,
    })
}

pub(crate) fn check_pins(root: &Path) -> Result<()> {
    definitions(root).map(|_| ())
}

fn definitions(root: &Path) -> Result<Registry> {
    let mut definitions: Registry = snapshot_json(&root.join("products.json"))?;
    ensure!(definitions.schema == 1, "unsupported input schema");
    definitions.products.sort_by(|a, b| a.id.cmp(&b.id));
    let mut seen = HashSet::new();
    for product in &mut definitions.products {
        validate_source(product)?;
        ensure!(
            seen.insert(product.id.clone()),
            "duplicate product: {}",
            product.id
        );
        for pin in &product.releases {
            ensure!(
                pin.sums_sha256.len() == 64
                    && pin
                        .sums_sha256
                        .bytes()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
                "invalid SHA256SUMS pin for {}",
                product.id
            );
            ensure!(
                pin.version
                    .major
                    .max(pin.version.minor)
                    .max(pin.version.patch)
                    <= i64::MAX as u64,
                "version exceeds the Registry API range"
            );
        }
        product
            .releases
            .sort_by(|a, b| b.version.cmp_precedence(&a.version));
        ensure!(
            product
                .releases
                .windows(2)
                .all(|p| p[0].version.cmp_precedence(&p[1].version).is_ne()),
            "ambiguous version for {}",
            product.id
        );
    }
    Ok(definitions)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_list_handles_release_formats_but_rejects_ambiguity() {
        let hash = "A".repeat(64);
        let list = format!("{hash}  pad-setup.exe\r\n{hash} *binary.zip\r\n");
        let values = read_sums(&list).unwrap();
        assert_eq!(values["binary.zip"], "a".repeat(64));
        assert!(read_sums(&format!("{list}{list}")).is_err());
        assert!(read_sums(&format!("{hash}  ../pad.zip")).is_err());
        assert!(read_sums(&format!("{}  pad.zip", "0".repeat(63))).is_err());
    }

    #[test]
    fn platform_and_channel_policy_is_explicit() {
        assert!(classify("windows-x64.msi", Channel::Stable).is_ok());
        assert!(classify("windows-x64.msi", Channel::Beta).is_err());
        assert!(classify("windows-arm64-setup.exe", Channel::Nightly).is_ok());
        assert!(classify("linux-x64-setup.exe", Channel::Stable).is_err());
        assert!(classify("macos-full.nupkg", Channel::Stable).is_err());
        assert_eq!(
            classify("macos.pkg", Channel::Stable).unwrap(),
            (Platform::Macos, InstallerKind::Pkg)
        );
    }
}
