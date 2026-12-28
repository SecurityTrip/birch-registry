//! Exercise the same CLI, trust pins and on-disk layout as a release job.
#[path = "../examples/support/mod.rs"]
mod support;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use birch_feed::{CatalogVerifier, Platform};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::TempDir;

const RELEASE: &str = "artifacts/birchpad/v0.9.7";
const SETUP: &str = "birchpad-0.9.7-windows-x64-setup.exe";
const SUMS: &str = "birchpad-0.9.7-SHA256SUMS.txt";
const DEMO: &[&str] = &[
    "demo",
    "--timestamp",
    "1800000000",
    "--expires",
    "1802592000",
    "--out-dir",
    "demo",
];

struct Fixture(TempDir);

impl Fixture {
    fn new() -> Self {
        let root = Self(tempfile::tempdir().unwrap());
        support::prepare(root.0.path()).unwrap();
        root
    }

    fn path(&self, file: &str) -> PathBuf {
        self.0.path().join(file)
    }
    fn asset(&self, file: &str) -> PathBuf {
        self.path(RELEASE).join(file)
    }
    fn call(&self, args: &[&str], key: Option<&SigningKey>) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_birch-registry"))
            .current_dir(self.0.path())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(key) = key {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(STANDARD.encode(key.to_bytes()).as_bytes())
                .unwrap();
        }
        child.wait_with_output().unwrap()
    }
    fn ok(&self, args: &[&str]) {
        let out = self.call(args, None);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    fn fails(&self, args: &[&str], reason: &str) {
        let out = self.call(args, None);
        let msg = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && msg.contains(reason),
            "{args:?}: {msg}"
        );
    }
    fn verifier(&self) -> CatalogVerifier {
        CatalogVerifier::new(&fs::read_to_string(self.path("demo/catalog.pub")).unwrap()).unwrap()
    }
    fn verify_args(&self) -> [&'static str; 7] {
        [
            "verify",
            "--trusted-keys",
            "demo/catalog.pub",
            "--catalog",
            "demo/catalog.json",
            "--now",
            "1800000001",
        ]
    }
}

fn edit(path: &Path, f: impl FnOnce(&mut Value)) {
    let mut doc: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    f(&mut doc);
    fs::write(path, serde_json::to_vec(&doc).unwrap()).unwrap();
}

#[test]
fn kit_accepts_the_catalog_and_only_one_installer_is_eligible_for_the_windows_pilot() {
    let f = Fixture::new();
    f.ok(DEMO);
    f.ok(&f.verify_args());
    let bytes = fs::read(f.path("demo/catalog.json")).unwrap();
    let doc = f
        .verifier()
        .verify(&bytes, 1_800_000_000, None)
        .unwrap()
        .document;
    assert_eq!(doc.products.len(), 2);
    assert!(doc.product("birch-hub").unwrap().releases.is_empty());
    let release = &doc.product("birchpad").unwrap().releases[0];
    assert_eq!(release.installers.len(), 6);
    assert!(
        release
            .installers
            .iter()
            .all(|p| !p.download.file.ends_with(".nupkg"))
    );
    let eligible: Vec<_> = release
        .installers
        .iter()
        .filter(|p| p.supports_setup(Platform::WindowsX64))
        .collect();
    assert_eq!(eligible.len(), 1);
    assert_eq!(eligible[0].download.file, SETUP);
    assert!(
        !release
            .installers
            .iter()
            .any(|p| p.download.platform == Platform::WindowsArm64)
    );
    for i in &release.installers {
        i.download
            .verify(fs::File::open(f.asset(&i.download.file)).unwrap(), 1024)
            .unwrap();
    }
    f.fails(DEMO, "empty");
    assert_eq!(bytes, fs::read(f.path("demo/catalog.json")).unwrap());
}

#[test]
fn rejects_bad_signature_wrong_trust_and_expiry() {
    let f = Fixture::new();
    f.ok(DEMO);
    let mut args = f.verify_args();
    args[6] = "1802591999";
    f.ok(&args);
    args[6] = "1802592000";
    f.fails(&args, "expired");
    let other = Fixture::new();
    other.ok(DEMO);
    fs::copy(other.path("demo/catalog.pub"), f.path("other.pub")).unwrap();
    let mut args = f.verify_args();
    args[2] = "other.pub";
    f.fails(&args, "signature");
    edit(&f.path("demo/catalog.json"), |doc| {
        doc["manifest"] = json!(
            doc["manifest"]
                .as_str()
                .unwrap()
                .replace("Birchpad", "Birchpaz")
        );
    });
    f.fails(&f.verify_args(), "signature");
}

#[test]
fn only_pinned_published_assets_from_the_exact_source_are_accepted() {
    for (key, value, reason) in [
        ("draft", json!(true), "draft"),
        ("tag_name", json!("v0.9.6"), "tag"),
        ("prerelease", json!(true), "channel"),
        ("published_at", Value::Null, "unpublished"),
        (
            "published_at",
            json!("2099-01-01T00:00:00Z"),
            "after catalog",
        ),
        (
            "html_url",
            json!("https://github.com/Other/Birchpad/releases/tag/v0.9.7"),
            "source",
        ),
    ] {
        let f = Fixture::new();
        edit(&f.asset("release.json"), |data| data[key] = value);
        f.fails(DEMO, reason);
        assert!(!f.path("demo/catalog.json").exists());
    }
    let f = Fixture::new();
    edit(&f.asset("release.json"), |data| {
        data["assets"][0]["browser_download_url"] = json!("https://other.example.org/file.exe")
    });
    f.fails(DEMO, "asset name or source");
}

#[test]
fn integrity_is_rechecked_on_both_build_and_verify() {
    let f = Fixture::new();
    f.ok(DEMO);
    let file = f.asset(SETUP);
    let mut bytes = fs::read(&file).unwrap();
    bytes[0] ^= 1;
    fs::write(&file, &bytes).unwrap();
    f.fails(DEMO, "SHA-256");
    f.fails(&f.verify_args(), "SHA-256");
    fs::write(&file, &bytes[1..]).unwrap();
    f.fails(DEMO, "size");
    fs::remove_file(&file).unwrap();
    f.fails(DEMO, "missing installer");
    let mut changed = fs::read(f.asset(SUMS)).unwrap();
    changed[0] ^= 1;
    fs::write(f.asset(SUMS), changed).unwrap();
    f.fails(DEMO, "reviewed pin");
}

#[test]
fn duplicates_and_ambiguous_versions_are_rejected() {
    let f = Fixture::new();
    edit(&f.asset("release.json"), |data| {
        let files = data["assets"].as_array_mut().unwrap();
        files.push(files[0].clone());
    });
    f.fails(DEMO, "duplicate release asset");
    let f = Fixture::new();
    edit(&f.path("products.json"), |data| {
        let pins = data["products"][0]["releases"].as_array_mut().unwrap();
        let mut extra = pins[0].clone();
        extra["version"] = json!("0.9.7+another-build");
        pins.push(extra);
    });
    f.fails(DEMO, "ambiguous version");
    let f = Fixture::new();
    edit(&f.path("products.json"), |data| {
        let entries = data["products"].as_array_mut().unwrap();
        entries.push(entries[1].clone());
    });
    f.fails(DEMO, "duplicate product");
}

#[test]
fn registry_changes_require_only_data_and_revocation_allows_an_empty_list() {
    let f = Fixture::new();
    edit(&f.path("products.json"), |doc| {
        doc["products"].as_array_mut().unwrap().push(json!({
            "id":"birch-logs","name":"Birch Logs","repository":"SecurityTrip/birch-logs","releases":[]}));
    });
    f.ok(DEMO);
    let doc = f
        .verifier()
        .verify(
            &fs::read(f.path("demo/catalog.json")).unwrap(),
            1_800_000_000,
            None,
        )
        .unwrap()
        .document;
    assert!(doc.product("birch-logs").is_some());
    edit(&f.path("products.json"), |doc| doc["products"] = json!([]));
    f.fails(&f.verify_args(), "does not match");
    f.ok(&[
        "demo",
        "--timestamp",
        "1800000001",
        "--expires",
        "1802592000",
        "--out-dir",
        "withdrawn",
    ]);
    f.ok(&[
        "verify",
        "--catalog",
        "withdrawn/catalog.json",
        "--trusted-keys",
        "withdrawn/catalog.pub",
        "--now",
        "1800000001",
    ]);
}

#[test]
fn build_is_reproducible_with_the_same_seed_and_requires_monotonic_publication() {
    let f = Fixture::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let key = SigningKey::from_bytes(&[13; 32]); // deterministic test key only
    fs::write(
        f.path("test.pub"),
        STANDARD.encode(key.verifying_key().as_bytes()),
    )
    .unwrap();
    edit(&f.asset("release.json"), |data| {
        data["published_at"] = json!("2020-01-01T00:00:00Z")
    });
    let build = |ts: u64, file: &str, extra: &[&str]| {
        let mut args = vec![
            "build",
            "--out",
            file,
            "--trusted-keys",
            "test.pub",
            "--timestamp",
        ];
        let stamp = ts.to_string();
        let expires = (now + 86400).to_string();
        args.extend([stamp.as_str(), "--expires", expires.as_str()]);
        args.extend_from_slice(extra);
        f.call(&args, Some(&key))
    };
    let first = build(now - 5, "first.json", &["--initial"]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        build(now - 5, "second.json", &["--initial"])
            .status
            .success()
    );
    assert_eq!(
        fs::read(f.path("first.json")).unwrap(),
        fs::read(f.path("second.json")).unwrap()
    );
    assert!(
        !build(now - 4, "first.json", &["--initial"])
            .status
            .success()
    );
    for ts in [now - 6, now - 5] {
        let output = build(ts, "reused.json", &["--previous", "first.json"]);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("newer"));
        assert!(!f.path("reused.json").exists());
    }
    assert!(
        build(now - 4, "third.json", &["--previous", "first.json"])
            .status
            .success()
    );
    f.ok(&[
        "verify",
        "--catalog",
        "third.json",
        "--trusted-keys",
        "test.pub",
        "--previous",
        "first.json",
    ]);
}

#[test]
fn untrusted_paths_and_mismatched_products_do_not_escape_the_snapshot() {
    let f = Fixture::new();
    edit(&f.path("products.json"), |doc| {
        doc["products"][0]["id"] = json!("../birchpad")
    });
    f.fails(DEMO, "invalid product id");
    let f = Fixture::new();
    edit(&f.path("products.json"), |doc| {
        doc["products"][0]["repository"] = json!("SecurityTrip/Other")
    });
    f.fails(DEMO, "wrong release");
    let f = Fixture::new();
    edit(&f.asset("release.json"), |doc| {
        doc["assets"][0]["name"] = json!("../other.exe")
    });
    f.fails(DEMO, "asset name or source");
}

#[cfg(unix)]
#[test]
fn symlinked_assets_are_not_read() {
    let f = Fixture::new();
    let original = f.asset(SETUP);
    let target = f.path("outside");
    fs::rename(&original, &target).unwrap();
    std::os::unix::fs::symlink(target, &original).unwrap();
    f.fails(DEMO, "invalid installer path");
}
