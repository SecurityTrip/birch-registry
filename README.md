# Birch Registry

English · [Русский](README.ru.md)

Builds the signed installer catalog for `GET /v2/catalog` used by Birch Hub. The Rust CLI is offline. A separate optional script stages public GitHub releases. Neither tool runs installers, uploads files or updates a live service.

[products.json](products.json) pins the checksum files for [Birchpad 1.0.0](https://github.com/SecurityTrip/Birchpad/releases/tag/v1.0.0) and [Birch Hub 0.1.1](https://github.com/SecurityTrip/birch-hub/releases/tag/v0.1.1). Hub self-updates use their own signing keys and `GET /v2/products/birch-hub/updates`. Birchpad keeps its existing v1 feed.

## Try a local catalog

Use the Rust toolchain in [rust-toolchain.toml](rust-toolchain.toml). Cargo fetches the locked dependencies, including [Birch Kit](https://github.com/SecurityTrip/birch-kit/commit/8990a34241d4b0473ddb51158a89aee4b2aa03e9), on the first build. Run from the repository root with fresh output directories.

```sh
cargo run --locked -- check --pins-only
cargo run --locked --example prepare_demo -- target/demo-input
cargo run --locked -- demo --input target/demo-input --timestamp 1800000000 --expires 1802592000 --out-dir target/demo
cargo run --locked -- verify --input target/demo-input --catalog target/demo/catalog.json --trusted-keys target/demo/catalog.pub --now 1800000001
```

The example generates text placeholders, including one update-only file which must be excluded. The test clock is fixed. Each `demo` run generates a fresh key in memory, writes the envelope and public key, then discards the private key. Use this pair for tests only. For repeatable signed bytes, `build` requires identical inputs, key order and timestamps.

## Check a published release

The optional Python 3.10+ helper downloads only the selected checksum lists and installers from public releases. The 13 selected installers total about 410 MB. Choose a new path for every snapshot.

```sh
python scripts/stage.py --out target/snapshot
cargo run --locked -- check --input target/snapshot
```

To work offline, prepare the same layout from local files and pass that directory to `--input`.

```text
snapshot/
  products.json
  artifacts/
    birchpad/v1.0.0/
      release.json
      birchpad-1.0.0-SHA256SUMS.txt
      birchpad-1.0.0-windows-x64-setup.exe
      ...all other installers in this release
```

`release.json` is the complete GitHub release API object for the pinned tag. Required fields are `tag_name`, `html_url`, `draft`, `prerelease`, `published_at` and `assets` with `name`, `size`, `browser_download_url`. The CLI derives exact GitHub URLs from the reviewed repository and tag. It checks the digest of the original checksum file bytes against the pin, reads each installer locally and checks its size and SHA-256 using Birch Kit. The limit is 1 GiB per installer and 1 MiB for the signed envelope. A snapshot alone cannot prove that a release remains published.

## Add a product or version

1. Review the publisher, GitHub owner and repository independently. Add a unique lowercase ID, display name and repository in `products.json`. An empty release list creates a product without installation actions.
2. For each published tag `v<V>`, review the release and provenance of its artifacts. Add version `<V>` without the leading v and the 64 lowercase hex characters of the SHA-256 of `<id>-<V>-SHA256SUMS.txt`. Keep its raw bytes unchanged. Release files use `<id>-<V>-<platform><suffix>`.
3. Rebuild a fresh snapshot and run the checks. Missing declared files, draft releases, duplicate entries, ambiguous versions, unexpected origins or inconsistent hashes stop the build. The catalog is sorted by product ID, descending SemVer precedence and file name.
4. Additions using an existing naming convention and supported installer format need no Hub change. New installer types require explicit support in the generator and client.

Only Windows x64 Setup is eligible for the consent-based launch pilot on a matching host. Windows ARM64 Setup, stable x64 MSI, macOS DMG/PKG and ZIP downloads are manual. The registry contains no shell commands. Velopack `-full.nupkg`, checksums, debug symbols and SBOMs are excluded. The release channel derives from SemVer. Stable has no prerelease suffix, beta includes beta* and rc*, and other prereleases use nightly.

## Publication controls

`build` reads one base64 Ed25519 seed from a protected standard input pipe, or two distinct seeds on separate lines for rotation. The trusted key file is provided separately. Never put private material in the repository, an argument, or a log. The checks workflow uses only ephemeral test keys.

```text
birch-registry build --input SNAPSHOT --timestamp T --expires E --trusted-keys KEYS --previous PREVIOUS --out NEW
birch-registry verify --input SNAPSHOT --catalog NEW --trusted-keys KEYS --previous PREVIOUS
```

Use `--initial` instead of `--previous PREVIOUS` only for the first publication. Use the last authenticated publication as the floor for every subsequent build. Both timestamps are UTC seconds with `0 < T <= now < E`. An expired prior document is checked at its own signing time only to recover its floor. The new signing time must increase. The output path must be new. Always verify the candidate independently and compare the published bytes with the verified envelope. The CLI does not publish.

Renew before expiry, for example weekly for a 30-day validity period. To withdraw a release, remove the pin and rebuild with a later timestamp. To restore a known-good selection, sign its reviewed inputs again with a later timestamp. Update both the release fallback and mirror. A previously cached document may remain valid until expiry. During key rotation configure both public keys, dual-sign during the transition, then retire the old key after consumers migrate.

## Prepare a signed catalog in GitHub Actions

[Prepare signed Birch catalog](.github/workflows/sign-catalog.yml) is a manual workflow for `SecurityTrip/birch-registry` on `main`. Configure the protected environment `registry-signing` to allow only `main` and require a release reviewer. Set its variable `BIRCH_REGISTRY_TRUSTED_KEYS` to the independent Registry public keys (standard base64, comma or whitespace separated). Set its secret `BIRCH_REGISTRY_SIGNING_KEYS` to one base64 seed per line, with a second line only during key rotation. Keep Hub self-update keys separate.

Review the commit and the pins in `products.json`, then choose **Actions → Prepare signed Birch catalog → Run workflow** on `main`. Keep `mode=renew` for updates and renewals. The workflow fetches the [current catalog](https://github.com/SecurityTrip/birch-registry/releases/download/catalog/catalog.json) and requires a valid signature and a strictly newer timestamp. For the first publication only, the repository owner explicitly chooses `mode=initial`. The file must return HTTP 404 at its direct URL and the release metadata must confirm the absence of the asset. Investigate unexpected errors before trying again. Never bootstrap around a failed renewal.

The job downloads the pinned public installers, verifies the files, signs a 30-day envelope through standard input and checks it again. Download the `birch-registry-catalog` workflow artifact within seven days. It contains only `catalog.json`. Check the file against the SHA-256 in the run summary. The workflow cannot publish a release. Before separate publication, ensure that the previous catalog has not changed since the run. Do not publish the artifact ZIP or use the demo catalog from the checks workflow.

## Automatic signature renewal

[GitHub Actions](.github/workflows/renew.yml) checks the live document, API mirror and release assets daily at 06:41 UTC. Once the signature is seven days old or has at most 14 days left, a dedicated locked branch renews it for 30 days from signing and verifies the published bytes. Only the validity window and signatures can change. New versions, withdrawals and key rotation still require manual review.

Use `check` to validate without publishing. The repository owner can run `renew-now` on `renewal-v1` for an early renewal. See the [operations guide in Russian](docs/renewal.md) for setup and recovery.

## Development

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

[CI](.github/workflows/checks.yml) exercises synthetic releases on Windows, Linux and macOS. A separate manually triggered job on main stages pinned public files.

Licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
