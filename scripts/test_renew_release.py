"""Simulate a mutable release at the urllib boundary. No network or publisher keys."""
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

if __package__:
    from . import renew_release as app, test_renew_payload as sample
else:
    import renew_release as app
    import test_renew_payload as sample


class Publication(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.key = sample.Ed25519PrivateKey.generate()
        env = dict(GITHUB_RUN_ID="7", GITHUB_RUN_ATTEMPT="1", GH_TOKEN="test-only",
                   TRUSTED_KEYS=sample.public(self.key))
        self.enterContext(patch.object(app.os, "environ", env))
        self.enterContext(patch.object(app.request, "build_opener", return_value=SimpleNamespace(open=self.open)))
        self.elapsed = 0
        self.enterContext(patch.object(app, "time", SimpleNamespace(
            time=lambda: sample.NOW, monotonic=lambda: self.elapsed, sleep=self.sleep)))
        self.reset("birch-hub")

    def reset(self, product):
        app.os.environ["GITHUB_REPOSITORY"] = "SecurityTrip/" + product
        self.feed = app.Feed()
        self.folder = self.root / product
        doc = sample.fixture(product)
        release = doc["releases"][0] if product == "birch-hub" else doc["products"][0]["releases"][0]
        file = release.get("packages", release.get("installers"))[0]
        self.package = dict(tag_name="v0.1.1", html_url=release["page"], draft=False, published_at="now",
                            assets=[dict(name=file["file"], state="uploaded", size=file["size"],
                                         digest="sha256:" + file["sha256"], browser_download_url=file["url"])])
        self.old = self.mirror = sample.signed(doc, self.key)
        self.new = sample.signed(sample.fixture(product, sample.NOW), self.key)
        self.assets = {1: (self.feed.name, self.old)}
        self.failure = None
        self.writes = []

    def sleep(self, seconds):
        self.elapsed += seconds

    def open(self, req, timeout):
        feed, url, method = self.feed, req.full_url, req.get_method()
        api = req.host in ("api.github.com", "uploads.github.com")
        self.assertEqual(req.get_header("Authorization"), "Bearer test-only" if api else None)
        if method != "GET":
            self.writes.append(method)
        if url == feed.mirror:
            body = self.mirror
        elif url.startswith(feed.download):
            name = url.removeprefix(feed.download)
            body, = [data for n, data in self.assets.values() if name == n]
            if name.startswith("pending-") and self.failure == "bad-read":
                body += b"!"
            if name.startswith("pending-") and self.failure == "concurrent":
                self.assets[3] = self.assets.pop(1)
        elif url == feed.base + "/tags/" + feed.tag:
            assets = [dict(id=i, name=n, digest=app.digest(data), size=len(data), state="uploaded",
                           browser_download_url=feed.download + n) for i, (n, data) in self.assets.items()]
            body = dict(tag_name=feed.tag, draft=False, prerelease=True, published_at="now", id=5, assets=assets)
        elif url == "https://api.github.com/repos/SecurityTrip/birch-hub/releases/tags/v0.1.1":
            body = self.package
        elif method == "POST":
            name = "pending-7-1-" + feed.name
            self.assertEqual(url, f"https://uploads.github.com/repos/{feed.repo}/releases/5/assets?name={name}")
            self.assets[2] = name, req.data
            body = dict(name=name, id=2, digest=app.digest(req.data), state="uploaded")
        else:
            self.assertTrue(url.startswith(feed.base + "/assets/"))
            item = int(url.rsplit("/", 1)[1])
            if method == "PATCH":
                name = json.loads(req.data)["name"]
                self.assertNotIn(name, [n for n, _ in self.assets.values()])
                if item == 2 and self.failure == "before-promotion":
                    raise OSError("promotion failed")
                self.assets[item] = name, self.assets[item][1]
                if (self.failure == "after-backup" and name.startswith("previous-")
                        or self.failure == "after-promotion" and item == 2):
                    raise OSError("lost PATCH response")
            else:
                self.assertEqual(method, "DELETE")
                del self.assets[item]
            body = {}
        response = io.BytesIO(json.dumps(body).encode() if api else body)
        response.status = 200
        return response

    def test_inspect_and_publish_both_fixed_assets(self):
        for product in ("birch-hub", "birch-registry"):
            self.reset(product)
            self.assertEqual(self.feed.inspect(self.folder), "due")
            self.assertEqual((self.folder / "previous.json").read_bytes(), self.old)
            self.assertEqual((self.folder / "mirror.json").read_bytes(), self.old)
            (self.folder / "candidate.json").write_bytes(self.new)
            self.feed.publish(self.folder)
            self.assertEqual(self.assets, {2: (self.feed.name, self.new)})
            self.assertEqual(self.writes, ["POST", "PATCH", "PATCH", "DELETE"])

    def test_failed_read_or_move_restores_previous_but_never_overwrites_newer(self):
        for failure in ("bad-read", "after-backup", "before-promotion", "after-promotion"):
            self.reset("birch-hub")
            self.failure = failure
            with self.assertRaises((ValueError, OSError)):
                self.feed.replace(self.feed.identity(self.old), self.old, self.new)
            self.assertEqual(app.fetch(self.feed.download + self.feed.name),
                             self.new if failure == "after-promotion" else self.old)
            self.assertFalse(any(n.startswith("pending-") for n, _ in self.assets.values()))

    def test_changed_head_or_package_blocks_publication(self):
        identity = self.feed.identity(self.old)
        self.assets[3] = self.assets.pop(1)
        with self.assertRaises(ValueError):
            self.feed.replace(identity, self.old, self.new)
        self.package["assets"][0]["digest"] = app.digest(b"changed")
        with self.assertRaises(ValueError):
            self.feed.inspect(self.folder)
        self.assertFalse(self.writes)

    def test_staged_changes_never_overwrite_a_concurrent_release(self):
        self.failure = "concurrent"
        with self.assertRaises(ValueError):
            self.feed.replace(self.feed.identity(self.old), self.old, self.new)
        self.assertEqual(self.assets, {3: (self.feed.name, self.old)})
        self.assertEqual(self.writes, ["POST", "DELETE"])

    def test_mirror_must_match_before_inspection_and_again_before_swap(self):
        self.mirror = self.old + b"\n"
        with self.assertRaises(ValueError):
            self.feed.inspect(self.folder)
        with self.assertRaises(ValueError):
            self.feed.replace(self.feed.identity(self.old), self.old, self.new)
        self.assertEqual(self.assets, {1: (self.feed.name, self.old)})
        self.assertNotIn("PATCH", self.writes)
        with self.assertRaisesRegex(ValueError, "did not converge"):
            app.wait_for(self.feed.mirror, self.new, 30, "Mirror")
        self.assertEqual(self.elapsed, 30)
        self.mirror = self.new
        app.wait_for(self.feed.mirror, self.new, 30, "Mirror")

    def test_token_cannot_go_to_mirror_or_survive_redirect(self):
        with self.assertRaises(ValueError):
            app.fetch(self.feed.mirror, api=True)
        redirect = app.Redirect().redirect_request
        target = "https://release-assets.githubusercontent.com/file"
        for url in (self.feed.base, self.feed.download):
            req = app.request.Request(url, headers={"Authorization": "Bearer test-only"})
            with self.assertRaises(ValueError):
                redirect(req, None, 302, "", {}, target)
        public = app.request.Request(self.feed.download + self.feed.name)
        self.assertFalse(redirect(public, None, 302, "", {}, target).has_header("Authorization"))
        with self.assertRaises(ValueError):
            redirect(public, None, 302, "", {}, "https://other.invalid/file")
