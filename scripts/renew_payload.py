"""Offline, time-only renewal of an authenticated Birch catalog or Hub feed."""
import argparse
import base64
from collections import namedtuple
import json
import os
from pathlib import Path
import re
import sys
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

DAY = 86400
TTL = 30 * DAY
MAX_BYTES = 1024 * 1024
HUB = "birch-hub"
REGISTRY = "birch-registry"
Publication = namedtuple("Publication", "document manifest keys")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    require(path.is_file() and not path.is_symlink(), "Expected a regular file")
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    require(0 < len(data) <= MAX_BYTES, "Invalid envelope size")
    return data


def b64(data):
    return base64.b64encode(data).decode("ascii")


def decode(text, size):
    require(isinstance(text, str), "Expected base64")
    raw = base64.b64decode(text, validate=True)
    require(len(raw) == size and b64(raw) == text, "Invalid base64")
    return raw


def configuration():
    repo = os.environ.get("GITHUB_REPOSITORY")
    require(repo in ("SecurityTrip/birch-hub", "SecurityTrip/birch-registry"), "Unexpected repository")
    trusted = {}
    for line in os.environ.get("TRUSTED_KEYS", "").splitlines():
        for key in line.partition("#")[0].replace(",", " ").split():
            require(key not in trusted, "Duplicate trusted key")
            trusted[key] = Ed25519PublicKey.from_public_bytes(decode(key, 32))
    require(trusted, "No trusted keys")
    return repo.split("/")[1], trusted


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "Duplicate JSON field")
    return obj


def fields(obj, names):
    require(isinstance(obj, dict) and set(obj) == set(names.split()), "Unexpected document fields")


def entries(items, key):
    require(isinstance(items, list), "Expected an array")
    seen = set()
    for item in items:
        require(isinstance(item, dict) and isinstance(item.get(key), str), "Invalid entry")
        identifier = item[key].partition("+")[0] if key == "version" else item[key]
        require(identifier not in seen, "Duplicate entry")
        seen.add(identifier)
        yield item


def validate_releases(releases, product, hub):
    if hub:
        require(isinstance(releases, list) and len(releases) == 1, "Expected one Hub version")
    for release in entries(releases, "version"):
        fields(release, "version page packages" if hub else "version page channel installers")
        version = release["version"]
        match = re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
                             r"(?:-([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*))?(?:\+([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*))?", version)
        require(match and all(int(n) < 2**63 for n in match.groups()[:3]), "Invalid version")
        pre = match[4] or ""
        require(all(not s.isdigit() or s == str(int(s)) for s in pre.split(".")), "Invalid prerelease")
        page = release["page"]
        require(isinstance(page, str) and re.fullmatch(r"https://github\.com/[A-Za-z0-9-]+/[A-Za-z0-9_.-]+/releases/tag/v"
                                                      + re.escape(version), page), "Invalid release page")
        if hub:
            require(not pre and not match[5] and page == f"https://github.com/SecurityTrip/birch-hub/releases/tag/v{version}",
                    "Unexpected Hub version or source")
            assets = release["packages"]
            require(isinstance(assets, list) and len(assets) == 1, "Expected one Hub package")
        else:
            expected = "stable" if not pre else "beta" if pre.startswith(("beta", "rc")) else "nightly"
            require(release["channel"] == expected, "Unexpected release channel")
            assets = release["installers"]
            require(assets, "Missing installers")
        for asset in entries(assets, "file"):
            fields(asset, "platform file url size sha256 " + ("sha1" if hub else "kind"))
            platform = asset["platform"]
            if hub:
                require(platform == "windows-x64" and re.fullmatch("[0-9a-f]{40}", asset["sha1"]), "Invalid Hub package")
                suffix = "-full.nupkg"
            else:
                kind = asset["kind"]
                require((platform in ("windows-x64", "windows-arm64") and kind in ("setup", "msi", "zip"))
                        or (platform in ("macos", "macos-x64", "macos-arm64") and kind in ("pkg", "dmg"))
                        or (platform in ("linux-x64", "linux-arm64") and kind == "zip"), "Invalid installer")
                suffix = "-setup.exe" if kind == "setup" else "." + kind
            name = f"{product}-{version}-{platform}{suffix}"
            require(asset["file"] == name and asset["url"] == f"{page.rsplit('/tag/', 1)[0]}/download/v{version}/{name}"
                    and type(asset["size"]) is int and 0 < asset["size"] <= 2**30
                    and re.fullmatch("[0-9a-f]{64}", asset["sha256"]), "Invalid asset")


def authenticate(data, product, trusted, now):
    require(len(data) <= MAX_BYTES, "Envelope too large")
    envelope = json.loads(data.decode("utf8"), object_pairs_hook=unique)
    fields(envelope, "manifest signatures")
    manifest, signatures = envelope["manifest"], envelope["signatures"]
    require(isinstance(manifest, str) and isinstance(signatures, list) and 1 <= len(signatures) <= 2,
            "Invalid signed envelope")
    keys = []
    for signature in entries(signatures, "key"):
        fields(signature, "key signature")
        key = signature["key"]
        require(key in trusted, "Untrusted signer")
        trusted[key].verify(decode(signature["signature"], 64), manifest.encode("utf8"))
        keys.append(key)
    doc = json.loads(manifest, object_pairs_hook=unique)
    fields(doc, "schema product timestamp expires " + ("releases" if product == HUB else "products"))
    require(type(doc["schema"]) is int and doc["schema"] == 1 and doc["product"] == product, "Unexpected feed")
    stamp, expires = doc["timestamp"], doc["expires"]
    require(type(stamp) is int and type(expires) is int and 0 < stamp <= now < expires < 2**63,
            "Invalid, expired or future document")
    if product == HUB:
        validate_releases(doc["releases"], HUB, True)
    else:
        for entry in entries(doc["products"], "id"):
            fields(entry, "id name releases")
            require(entry["id"] != REGISTRY and re.fullmatch("[a-z][a-z0-9-]{0,47}", entry["id"])
                    and isinstance(entry["name"], str) and entry["name"].strip(), "Invalid catalog product")
            validate_releases(entry["releases"], entry["id"], False)
    return Publication(doc, manifest, keys)


def due(doc, now):
    return now - doc["timestamp"] >= 7 * DAY or doc["expires"] - now <= 14 * DAY


def renew(previous, stamp, force=False):
    doc, manifest, _ = previous
    require(doc["timestamp"] < stamp < doc["expires"] and (force or due(doc, stamp)), "Not due for renewal")
    require(stamp + TTL > doc["expires"], "Renewal must extend expiry")
    # Both publishers emit decimal timestamps. Preserve every other signed byte,
    # including key order and the original Rust/Python serializer's escaping.
    for key, value in (("timestamp", stamp), ("expires", stamp + TTL)):
        pattern = rf'("{key}"\s*:\s*){doc[key]}(?=\s*[,}}])'
        manifest, count = re.subn(pattern, lambda m: m[1] + str(value), manifest)
        require(count == 1, "Ambiguous timestamp")
    return manifest


def sign(previous, stamp, stream, force=False):
    manifest = renew(previous, stamp, force)
    require(not stream.isatty(), "Signing keys require a protected pipe")
    data = stream.read(257)
    require(len(data) <= 256, "Signing input too long")
    signers = {}
    for line in data.splitlines():
        if line.strip():
            private = Ed25519PrivateKey.from_private_bytes(decode(line.strip().decode("ascii"), 32))
            key = b64(private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
            require(key in previous.keys and key not in signers, "Unexpected or duplicate signer")
            signers[key] = private
    require(len(signers) == len(previous.keys), "Missing signer")
    signatures = [{"key": key, "signature": b64(signers[key].sign(manifest.encode("utf8")))} for key in previous.keys]
    return json.dumps({"manifest": manifest, "signatures": signatures}, ensure_ascii=False,
                      separators=(",", ":")).encode("utf8")


def verify(previous, candidate, force=False):
    doc, manifest, keys = candidate
    require(keys == previous.keys and manifest == renew(previous, doc["timestamp"], force), "Unexpected change to signed data")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("plan", "sign", "verify"):
        command = commands.add_parser(name)
        command.add_argument("--force", action="store_true", help="Skip the renewal schedule only")
        command.add_argument("--previous", type=Path, required=True)
        command.add_argument("--mirror", type=Path, required=True)
        if name == "sign":
            command.add_argument("--out", type=Path, required=True)
        if name == "verify":
            command.add_argument("--candidate", type=Path, required=True)
    args = parser.parse_args()
    product, trusted = configuration()
    raw = read(args.previous)
    require(raw == read(args.mirror), "Mirror and publication differ")
    now = int(time.time())
    previous = authenticate(raw, product, trusted, now)
    if args.action == "plan":
        if args.force or due(previous.document, now):
            renew(previous, now, args.force)
            print("due")
        else:
            print("fresh")
    elif args.action == "sign":
        candidate = sign(previous, now, sys.stdin.buffer, args.force)
        require(int(time.time()) < previous.document["expires"], "Publication expired during signing")
        verify(previous, authenticate(candidate, product, trusted, now), args.force)
        with args.out.open("xb") as output:
            output.write(candidate)
    else:
        verify(previous, authenticate(read(args.candidate), product, trusted, now), args.force)


if __name__ == "__main__":
    try:
        main()
    except (InvalidSignature, ValueError, TypeError, OSError, RecursionError) as error:
        # Never include malformed stdin, raw document fields or untrusted text in logs.
        raise SystemExit(f"Renewal rejected ({type(error).__name__})") from None
