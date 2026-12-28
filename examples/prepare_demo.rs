//! Create a deterministic local release snapshot for offline testing.
mod support;
use anyhow::{Context, Result, bail, ensure};
use std::{env, path::Path};
use support::prepare;

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let (Some(target), None) = (args.next(), args.next()) else {
        bail!("usage: cargo run --example prepare_demo -- <empty-dir>");
    };
    ensure!(!target.is_empty(), "the output directory path is empty");
    let root = Path::new(&target);
    prepare(root).with_context(|| format!("cannot prepare demo in {}", root.display()))
}
