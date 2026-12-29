"""Offline renewal tests with disposable Ed25519 keys only."""
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

if __package__:
    from . import renew_payload as app
else:
    import renew_payload as app

NOW = 1_850_000_000
DAY = app.DAY


def public(key):
    return app.b64(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def seeds(keys):
    return "".join(app.b64(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())) + "\n"
                   for key in keys).encode("ascii")


def signed(doc, *keys):
    text = doc if isinstance(doc, str) else json.dumps(doc, ensure_ascii=False)
    signatures = [{"key": public(key), "signature": app.b64(key.sign(text.encode()))} for key in keys]
    return json.dumps({"manifest": text, "signatures": signatures}).encode()


def fixture(product=app.HUB, stamp=NOW - 7 * DAY, expiry=None, version="0.1.1"):
    hub = product == app.HUB
    base = "https://github.com/SecurityTrip/birch-hub/releases"
    name = f"birch-hub-{version}-windows-x64" + ("-full.nupkg" if hub else "-setup.exe")
    asset = dict(platform="windows-x64", file=name, sha256="a" * 64, size=123,
                 url=f"{base}/download/v{version}/{name}")
    release = dict(version=version, page=f"{base}/tag/v{version}")
    doc = dict(schema=1, product=product, timestamp=stamp, expires=stamp + app.TTL if expiry is None else expiry)
    if hub:
        asset["sha1"] = "b" * 40
        release["packages"] = [asset]
        doc["releases"] = [release]
    else:
        asset["kind"] = "setup"
        release.update(channel="stable", installers=[asset])
        doc["products"] = [dict(id=app.HUB, name="Берёза", releases=[release])]
    return doc


class Renewal(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.other = (Ed25519PrivateKey.generate() for _ in range(3))
        self.keys = f"{public(self.a)}, # primary\n{public(self.b)}"
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.old, self.mirror, self.new = (Path(temp.name) / n for n in ("old", "mirror", "new"))
        self.publish(fixture())

    def publish(self, doc, *keys):
        data = signed(doc, *(keys or [self.a]))
        self.old.write_bytes(data)
        self.mirror.write_bytes(data)

    def run_cli(self, action, product=app.HUB, force=False, secret=None, trusted=None):
        args = ["renew_payload.py", action, "--previous", str(self.old), "--mirror", str(self.mirror)]
        if action != "plan":
            args += ["--out" if action == "sign" else "--candidate", str(self.new)]
        if force:
            args.append("--force")
        env = {"GITHUB_REPOSITORY": f"SecurityTrip/{product}",
               "TRUSTED_KEYS": self.keys if trusted is None else trusted}
        stdin = SimpleNamespace(buffer=io.BytesIO(seeds([self.a]) if secret is None else secret))
        output = io.StringIO()
        with (patch.object(app.sys, "argv", args), patch.object(app.sys, "stdin", stdin),
              patch.object(app.sys, "stdout", output), patch.object(app.os, "environ", env),
              patch.object(app.time, "time", return_value=NOW)):
            app.main()
        return output.getvalue()

    def test_two_publishers_preserve_every_non_clock_byte_and_signer(self):
        for product in (app.HUB, app.REGISTRY):
            doc = fixture(product)
            self.publish(doc, self.a, self.b)
            self.assertEqual(self.run_cli("plan", product), "due\n")
            self.run_cli("sign", product, secret=seeds([self.b, self.a]))
            self.run_cli("verify", product)
            candidate = json.loads(self.new.read_bytes())
            self.assertEqual([item["key"] for item in candidate["signatures"]], [public(self.a), public(self.b)])
            doc.update(timestamp=NOW, expires=NOW + app.TTL)
            self.assertEqual(candidate["manifest"], json.dumps(doc, ensure_ascii=False))
            for sig, key in zip(candidate["signatures"], (self.a, self.b)):
                key.public_key().verify(app.decode(sig["signature"], 64), candidate["manifest"].encode())
            with self.assertRaises(FileExistsError):
                self.run_cli("sign", product, secret=seeds([self.a, self.b]))
            self.new.unlink()

    def test_age_and_time_remaining_boundaries(self):
        for age, left, expected in ((7 * DAY - 1, 23 * DAY + 1, "fresh"), (7 * DAY, 23 * DAY, "due"),
                                    (1, 14 * DAY + 1, "fresh"), (1, 14 * DAY, "due"), (1, 1, "due")):
            self.publish(fixture(stamp=NOW - age, expiry=NOW + left))
            self.assertEqual(self.run_cli("plan"), expected + "\n")

    def test_force_only_bypasses_schedule(self):
        self.publish(fixture(stamp=NOW - 1))
        self.assertEqual(self.run_cli("plan"), "fresh\n")
        self.assertEqual(self.run_cli("plan", force=True), "due\n")
        with self.assertRaises(ValueError):
            self.run_cli("sign")
        self.run_cli("sign", force=True)
        with self.assertRaises(ValueError):
            self.run_cli("verify")
        self.run_cli("verify", force=True)
        self.new.unlink()
        for stamp, expiry in [(0, NOW + 1), (NOW, NOW + 1), (NOW + 1, NOW + 2),
                              (NOW - 1, NOW), (NOW - 1, NOW + app.TTL), (NOW - 1, NOW + app.TTL + 1)]:
            self.publish(fixture(stamp=stamp, expiry=expiry))
            with self.assertRaises(ValueError):
                self.run_cli("sign", force=True)
            self.assertFalse(self.new.exists())

    def test_mirror_must_match_exactly_in_every_mode(self):
        self.mirror.write_bytes(self.old.read_bytes() + b"\n")
        for cmd in ("plan", "sign", "verify"):
            with self.assertRaisesRegex(ValueError, "Mirror"):
                self.run_cli(cmd, force=True)

    def test_different_or_missing_keys_require_manual_rotation(self):
        for secret in (b"", b"broken", b"x" * 257, seeds([self.b]), seeds([self.a, self.a]),
                       seeds([self.a, self.b]), seeds([self.other])):
            with self.assertRaises(ValueError):
                self.run_cli("sign", secret=secret)
        self.publish(fixture(), self.a, self.b)
        with self.assertRaises(ValueError):
            self.run_cli("sign")
        for keys in ((self.other,), (self.a, self.other), (self.a, self.a)):
            self.publish(fixture(), *keys)
            with self.assertRaises(ValueError):
                self.run_cli("plan")

    def test_verify_rejects_signed_content_changes_and_wrong_clock(self):
        for product in (app.HUB, app.REGISTRY):
            self.publish(fixture(product))
            current = fixture(product, NOW)
            changed = fixture(product, NOW)
            if product == app.HUB:
                changed["releases"][0]["packages"][0]["sha256"] = "c" * 64
            else:
                changed["products"][0]["name"] = "Changed"
            for candidate in (signed(fixture(product, NOW, version="0.1.2"), self.a),
                              signed(current, self.b), signed(current, self.a, self.b), signed(changed, self.a),
                              signed(fixture(product, NOW + 1), self.a), signed(fixture(product), self.a),
                              signed(dict(current, expires=NOW + app.TTL - 1), self.a)):
                self.new.write_bytes(candidate)
                with self.assertRaises(ValueError):
                    self.run_cli("verify", product, force=True)

    def test_bad_signature_wrong_trust_wrong_repository_and_duplicate_data(self):
        bad = self.old.read_bytes().replace(b"0.1.1", b"0.1.2")
        self.old.write_bytes(bad)
        self.mirror.write_bytes(bad)
        with self.assertRaises(InvalidSignature):
            self.run_cli("plan")
        self.publish(fixture())
        for product in ("rogue", app.REGISTRY):
            with self.assertRaises(ValueError):
                self.run_cli("plan", product)
        for trust in ("", public(self.other), self.keys + "," + public(self.a)):
            with self.assertRaises(ValueError):
                self.run_cli("plan", trusted=trust)
        duplicate = fixture(app.REGISTRY)
        duplicate["products"] *= 2
        self.publish(duplicate)
        with self.assertRaises(ValueError):
            self.run_cli("plan", app.REGISTRY)
        for doc in (dict(fixture(), schema=True), dict(fixture(), schema=2), dict(fixture(), timestamp=NOW + 1),
                    dict(fixture(), expires=NOW), dict(fixture(), releases=fixture()["releases"] * 2),
                    json.dumps(fixture()).replace('"size": 123', '"size": 123, "size": 123')):
            self.publish(doc)
            with self.assertRaises(ValueError):
                self.run_cli("plan")
        self.old.write_bytes(b" " * (app.MAX_BYTES + 1))
        with self.assertRaises(ValueError):
            self.run_cli("plan")


if __name__ == "__main__":
    unittest.main()
