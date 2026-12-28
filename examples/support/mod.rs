//! Create a deterministic local release for the registry demo. No downloads or signing.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const REPOSITORY: &str = "SecurityTrip/Birchpad";
const VERSION: &str = "0.9.7";
const PACKAGES: &[&str] = &[
    "windows-x64-setup.exe",
    "windows-x64.zip",
    "windows-x64.msi",
    "macos.pkg",
    "macos.dmg",
    "linux-x64.zip",
    // The registry must omit this update-only package from the installer catalog.
    "windows-x64-full.nupkg",
];

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    File::create_new(path)
        .and_then(|mut file| file.write_all(bytes))
        .with_context(|| format!("cannot write new file {}", path.display()))
}

fn write_asset(dir: &Path, name: &str, bytes: &[u8]) -> Result<Value> {
    write_new(&dir.join(name), bytes)?;
    Ok(json!({
        "name": name,
        "browser_download_url": format!(
            "https://github.com/{REPOSITORY}/releases/download/v{VERSION}/{name}"
        ),
        "size": bytes.len(),
    }))
}

pub fn prepare(root: &Path) -> Result<()> {
    if !root.try_exists()? {
        fs::create_dir_all(root)?;
    }
    ensure!(
        root.symlink_metadata()?.is_dir() && root.read_dir()?.next().transpose()?.is_none(),
        "expected an empty directory, refusing to overwrite {}",
        root.display()
    );

    let mut dir = root.to_path_buf();
    let tag = format!("v{VERSION}");
    for part in ["artifacts", "birchpad", tag.as_str()] {
        dir.push(part);
        fs::create_dir(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }

    let mut assets = Vec::new();
    let mut sums = Vec::new();
    for suffix in PACKAGES {
        let name = format!("birchpad-{VERSION}-{suffix}");
        let content = format!("Demo file for {name}. Contains plain text only.\n");
        assets.push(write_asset(&dir, &name, content.as_bytes())?);
        let digest = hex::encode(Sha256::digest(content.as_bytes()));
        writeln!(sums, "{digest}  {name}")?;
    }

    // Pin the exact checksum file bytes, including the final LF on every platform.
    let sums_name = format!("birchpad-{VERSION}-SHA256SUMS.txt");
    let sums_sha256 = hex::encode(Sha256::digest(&sums));
    assets.push(write_asset(&dir, &sums_name, &sums)?);

    let release = json!({
        "tag_name": tag,
        "html_url": format!("https://github.com/{REPOSITORY}/releases/tag/v{VERSION}"),
        "draft": false,
        "prerelease": false,
        "published_at": "2020-01-01T00:00:00Z",
        "assets": assets,
    });
    write_new(
        &dir.join("release.json"),
        &serde_json::to_vec_pretty(&release)?,
    )?;

    let products = json!({
        "schema": 1,
        "products": [
            {
                "id": "birchpad",
                "name": "Birchpad",
                "repository": REPOSITORY,
                "releases": [{"version": VERSION, "sums_sha256": sums_sha256}],
            },
            {
                "id": "birch-hub",
                "name": "Birch Hub",
                "repository": "SecurityTrip/birch-hub",
                "releases": [],
            },
        ],
    });
    write_new(
        &root.join("products.json"),
        &serde_json::to_vec_pretty(&products)?,
    )
}
