mod publish;
mod snapshot;

use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, ensure};
use birch_feed::{Catalog, CatalogVerifier, InstallerKind, Platform};
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    version,
    about = "Build and check local Birch installer catalogs without network access"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Source {
    /// Directory containing products.json and the artifacts tree.
    #[arg(long, default_value = ".")]
    input: PathBuf,
    /// Signing time in UTC seconds since the Unix epoch.
    #[arg(long)]
    timestamp: u64,
    /// First invalid second in UTC.
    #[arg(long)]
    expires: u64,
}

#[derive(Subcommand)]
enum Command {
    /// Check pins and files locally without reading any signing key.
    Check {
        #[arg(long, default_value = ".")]
        input: PathBuf,
        /// Only validate the reviewed products.json. This does not inspect release files.
        #[arg(long)]
        pins_only: bool,
    },
    /// Sign with a fresh ephemeral test key. Writes catalog.json and catalog.pub.
    Demo {
        #[command(flatten)]
        source: Source,
        /// A new or empty directory for test outputs.
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Sign an approved snapshot. Pipe one base64 Ed25519 seed per line (two during rotation).
    Build {
        #[command(flatten)]
        source: Source,
        /// File with independently pinned public keys.
        #[arg(long)]
        trusted_keys: PathBuf,
        /// Prior signed catalog. Required unless explicitly bootstrapping.
        #[arg(long, required_unless_present = "initial", conflicts_with = "initial")]
        previous: Option<PathBuf>,
        /// Explicitly authorize a first publication without an earlier timestamp.
        #[arg(long)]
        initial: bool,
        /// New output file. No existing file will be replaced.
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify an envelope and compare it with the local snapshot and its files.
    Verify {
        #[arg(long, default_value = ".")]
        input: PathBuf,
        #[arg(long)]
        catalog: PathBuf,
        #[arg(long)]
        trusted_keys: PathBuf,
        /// Optional floor from the prior publication.
        #[arg(long)]
        previous: Option<PathBuf>,
        /// Override the current UTC time for offline tests.
        #[arg(long)]
        now: Option<u64>,
    },
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn report(catalog: &Catalog) {
    println!("{} products", catalog.products.len());
    for product in &catalog.products {
        println!("{} ({})", product.name, product.id);
        if product.releases.is_empty() {
            println!("  No published installers selected");
        }
        for release in &product.releases {
            println!("  {} [{:?}]", release.version, release.channel);
            for file in &release.installers {
                let action = if file.supports_setup(Platform::WindowsX64) {
                    "Windows x64 setup after consent"
                } else if file.kind == InstallerKind::Zip {
                    "download and extract"
                } else {
                    "manual download"
                };
                println!(
                    "    {} ({} bytes) — {action}",
                    file.download.file, file.download.size
                );
            }
        }
    }
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Check {
            input,
            pins_only: true,
        } => {
            snapshot::check_pins(&input)?;
            println!("Product definitions and pins are valid. No release files checked.");
        }
        Command::Check {
            input,
            pins_only: false,
        } => {
            let time = now()?;
            report(&snapshot::assemble(&input, time, time + 1)?);
        }
        Command::Demo { source, out_dir } => {
            let catalog = snapshot::assemble(&source.input, source.timestamp, source.expires)?;
            let key = publish::test_key()?;
            let public = publish::public_key(&key);
            let trust = CatalogVerifier::new(&public)?;
            let bytes = publish::sign(&catalog, &[key], &trust, source.timestamp, None)?;
            if out_dir.try_exists()? {
                ensure!(
                    out_dir.symlink_metadata()?.is_dir()
                        && out_dir.read_dir()?.next().transpose()?.is_none(),
                    "demo output directory must be empty"
                );
            }
            publish::write_new(&out_dir.join("catalog.pub"), public.as_bytes())?;
            publish::write_new(&out_dir.join("catalog.json"), &bytes)?;
            println!("Test catalog only. The ephemeral signing key was discarded.");
            report(&catalog);
        }
        Command::Build {
            source,
            trusted_keys,
            previous,
            initial: _,
            out,
        } => {
            let catalog = snapshot::assemble(&source.input, source.timestamp, source.expires)?;
            let trust = publish::verifier(&trusted_keys)?;
            ensure!(
                !io::stdin().is_terminal(),
                "supply signing material through a protected pipe"
            );
            let keys = publish::read_keys(io::stdin().lock())?;
            let bytes = publish::sign(&catalog, &keys, &trust, now()?, previous.as_deref())?;
            publish::write_new(&out, &bytes)?;
            report(&catalog);
        }
        Command::Verify {
            input,
            catalog,
            trusted_keys,
            previous,
            now: at,
        } => {
            let trust = publish::verifier(&trusted_keys)?;
            let doc = publish::verify(
                &publish::read_catalog(&catalog)?,
                &trust,
                at.unwrap_or(now()?),
                previous.as_deref(),
            )?;
            publish::check_snapshot(&doc, &input)?;
            println!("Verified signed catalog and selected local artifacts");
            report(&doc);
        }
    }
    Ok(())
}
