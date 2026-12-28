"""Optional download step for a reviewed products.json. No signing, extraction, or execution."""
import argparse
import hashlib
import json
import re
import shutil
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

MAX_METADATA = 4 * 1024 * 1024
MAX_INSTALLER = 1024 * 1024 * 1024
HOSTS = {"api.github.com", "github.com", "release-assets.githubusercontent.com",
         "objects.githubusercontent.com", "github-releases.githubusercontent.com"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


class GithubRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urllib.parse.urlsplit(newurl)
        require(url.scheme == "https" and url.netloc in HOSTS, "unexpected redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


client = urllib.request.build_opener(GithubRedirect())


def fetch(url, dest, limit, size=None, expected=None):
    digest = hashlib.sha256()
    total = 0
    with client.open(url, timeout=60) as remote, dest.open("xb") as output:
        while block := remote.read(256 * 1024):
            total += len(block)
            require(total <= limit, f"size limit exceeded for {dest.name}")
            digest.update(block)
            output.write(block)
    if size is not None:
        require(size == total, f"size mismatch for {dest.name}")
    if expected is not None:
        require(digest.hexdigest() == expected, f"SHA-256 mismatch for {dest.name}")


def stage_release(product, pin, root):
    product_id, repo, version = product["id"], product["repository"], pin["version"]
    require(re.fullmatch(r"[a-z][a-z0-9-]{0,47}", product_id), "invalid product id")
    require(re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9][A-Za-z0-9._-]*", repo), "invalid repository")
    require(re.fullmatch(r"[0-9][0-9A-Za-z.+-]{0,99}", version), "invalid version")
    require(re.fullmatch(r"[a-f0-9]{64}", pin["sums_sha256"]), "missing checksum pin")
    tag = "v" + version
    directory = root / "artifacts" / product_id / tag
    directory.mkdir(parents=True)
    base = f"https://github.com/{repo}/releases"
    release = directory / "release.json"
    fetch(f"https://api.github.com/repos/{repo}/releases/tags/{tag}", release, MAX_METADATA)
    info = json.loads(release.read_bytes())
    require(info["draft"] is False and info.get("published_at") and info["tag_name"] == tag
            and info["html_url"] == f"{base}/tag/{tag}", f"unexpected release for {product_id}")
    assets = {entry["name"]: entry for entry in info["assets"]}
    require(len(assets) == len(info["assets"]), "duplicate release assets")
    prefix = f"{product_id}-{version}-"

    def get(name, expected, limit):
        item = assets[name]
        url = f"{base}/download/{tag}/{name}"
        require(item["browser_download_url"] == url, f"unexpected source for {name}")
        require(0 < item["size"] <= limit, f"invalid asset size for {name}")
        if item.get("digest"):
            require(item["digest"] == "sha256:" + expected, f"GitHub digest mismatch for {name}")
        print(f"Checking {name}", flush=True)
        fetch(url, directory / name, item["size"], item["size"], expected)

    sums = prefix + "SHA256SUMS.txt"
    get(sums, pin["sums_sha256"], MAX_METADATA)
    hashes = {}
    for line in (directory / sums).read_text(encoding="utf-8").splitlines():
        if not line:
            continue
        match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *]([a-zA-Z0-9._+-]+)", line)
        require(match and match[2] not in hashes, "invalid or duplicate checksum")
        hashes[match[2]] = match[1].lower()
    for name in sorted(assets):
        if name.endswith((".exe", ".msi", ".zip", ".dmg", ".pkg")):
            require(name.startswith(prefix) and name in hashes, f"unexpected installer: {name}")
            get(name, hashes[name], MAX_INSTALLER)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--products", type=Path, default=Path("products.json"))
    parser.add_argument("--out", type=Path, required=True, help="new snapshot directory")
    args = parser.parse_args()
    require(not args.out.exists(), "refusing to overwrite an existing directory")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.out.parent) as temporary:
        root = Path(temporary) / "snapshot"
        root.mkdir()
        shutil.copyfile(args.products, root / "products.json")
        data = json.loads((root / "products.json").read_bytes())
        require(data["schema"] == 1, "unsupported products schema")
        for product in data["products"]:
            for pin in product["releases"]:
                stage_release(product, pin, root)
        root.rename(args.out)
    print(f"Snapshot ready in {args.out}. Run birch-registry check --input {args.out}")


if __name__ == "__main__":
    main()
