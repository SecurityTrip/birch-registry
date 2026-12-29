"""Renew the existing fixed GitHub asset. No release, version or URL is supplied as input."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib import error, parse, request

if __package__:
    from . import renew_payload as payload
else:
    import renew_payload as payload

require = payload.require
SOURCES = {
    "birch-registry": ("catalog", "catalog.json", "https://api.birchpad.ru/v2/catalog"),
    "birch-hub": ("updates", "birch-hub-updates.json", "https://api.birchpad.ru/v2/products/birch-hub/updates"),
}
HOSTS = {"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
         "github-releases.githubusercontent.com"}


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class Redirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = parse.urlsplit(newurl)
        require(req.host in HOSTS and req.get_method() == "GET" and not req.has_header("Authorization")
                and target.scheme == "https" and target.netloc in HOSTS, "Unexpected redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, method="GET", data=None, api=False):
    # Only GET requests are safe to replay after a timeout or a lost response.
    for delay in (0, 4, 12, 25):
        if delay:
            time.sleep(delay)
        try:
            return once(url, method, data, api)
        except (OSError, error.URLError) as exc:
            status = getattr(exc, "code", None)
            if method != "GET" or delay == 25 or status not in (None, 429, 500, 502, 503, 504):
                raise
            print(f"{parse.urlsplit(url).hostname}: retrying GET ({status or 'network'})", file=sys.stderr)


def once(url, method, data, api):
    headers = {"User-Agent": "Birch-Feed-Renewal/1", "Accept-Encoding": "identity"}
    if api:
        target = parse.urlsplit(url)
        require(target.scheme == "https" and target.netloc in {"api.github.com", "uploads.github.com"},
                "Unexpected API host")
        headers.update({"Accept": "application/vnd.github+json", "Content-Type": "application/json"})
        if token := os.getenv("GH_TOKEN"):
            headers["Authorization"] = "Bearer " + token
    req = request.Request(url, method=method, headers=headers, data=data)
    with request.build_opener(Redirect()).open(req, timeout=30) as response:
        limit = 4 * payload.MAX_BYTES if api else payload.MAX_BYTES
        body = response.read(limit + 1)
        require(response.status in (200, 201, 204) and len(body) <= limit, "Unexpected response")
        if api:
            return json.loads(body) if body else None
        return body


class Feed:
    def __init__(self):
        self.product, self.trusted = payload.configuration()
        self.tag, self.name, self.mirror = SOURCES[self.product]
        self.repo = "SecurityTrip/" + self.product
        self.base = "https://api.github.com/repos/" + self.repo + "/releases"
        self.download = f"https://github.com/{self.repo}/releases/download/{self.tag}/"

    def metadata(self):
        meta = fetch(f"{self.base}/tags/{self.tag}", api=True)
        require(meta["tag_name"] == self.tag and meta["draft"] is False and meta["prerelease"] is True
                and not meta.get("immutable") and meta["published_at"] and type(meta["id"]) is int,
                "Expected a published metadata release")
        return meta

    def identity(self, raw):
        meta = self.metadata()
        item, = [a for a in meta["assets"] if a["name"] == self.name]
        require(item["state"] == "uploaded" and item["digest"] == digest(raw) and item["size"] == len(raw)
                and item["browser_download_url"] == self.download + self.name and type(item["id"]) is int,
                "Published file changed")
        return {"release": meta["id"], "asset": item["id"], "digest": digest(raw)}

    def packages(self, doc):
        # Only query GitHub metadata. Never follow an arbitrary URL from the document.
        for product in doc.get("products", [doc]):
            for release in product["releases"]:
                page = release["page"]
                match = re.fullmatch(r"https://github\.com/(SecurityTrip/[A-Za-z0-9_.-]+)/releases/tag/(v[^/]+)", page)
                require(match, "Unexpected publisher")
                repo, tag = match.groups()
                meta = fetch(f"https://api.github.com/repos/{repo}/releases/tags/{parse.quote(tag, safe='')}", api=True)
                require(meta["tag_name"] == tag and meta["html_url"] == page and not meta["draft"]
                        and meta["published_at"], "Release unavailable")
                for file in release.get("packages", release.get("installers")):
                    item, = [a for a in meta["assets"] if a["name"] == file["file"]]
                    require(item["state"] == "uploaded" and item["size"] == file["size"]
                            and item["digest"] == "sha256:" + file["sha256"]
                            and item["browser_download_url"] == file["url"], "Release asset mismatch")

    def inspect(self, folder, force=False):
        raw = fetch(self.download + self.name)
        now = int(time.time())
        old = payload.authenticate(raw, self.product, self.trusted, now)
        mirror = fetch(self.mirror)
        require(mirror == raw, "Mirror differs from GitHub")
        identity = self.identity(raw)
        self.packages(old.document)
        expiry = datetime.fromtimestamp(old.document["expires"], timezone.utc)
        print(f"{self.product}: verified publication and packages, expires {expiry.isoformat()}", file=sys.stderr)
        folder.mkdir(parents=True, exist_ok=False)
        (folder / "previous.json").write_bytes(raw)
        (folder / "mirror.json").write_bytes(mirror)
        (folder / "identity.json").write_text(json.dumps(identity), encoding="utf8")
        if force or payload.due(old.document, now):
            payload.renew(old, now, force)
            return "due"
        return "fresh"

    def asset(self, item, method, name=None):
        require(type(item) is int, "Bad asset id")
        data = json.dumps({"name": name}).encode() if name else None
        return fetch(f"{self.base}/assets/{item}", method, data, api=True)

    def replace(self, identity, raw, candidate):
        # Upload and read back before touching the canonical name. Keep the old
        # asset recoverable until the new one is visible at the permanent URL.
        run = os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"]
        require(re.fullmatch(r"[0-9]+-[0-9]+", run), "Invalid run")
        pending, backup = (f"{prefix}-{run}-{self.name}" for prefix in ("pending", "previous"))
        require(self.identity(raw) == identity, "Publication changed before upload")
        upload = f"https://uploads.github.com/repos/{self.repo}/releases/{identity['release']}/assets"
        staged = fetch(upload + "?name=" + pending, "POST", candidate, api=True)
        require(staged["name"] == pending and type(staged["id"]) is int
                and staged["digest"] == digest(candidate) and staged["state"] == "uploaded",
                "Staged upload failed")
        previous = identity["asset"]
        try:
            require(fetch(self.download + pending) == candidate, "Staged download differs")
            require(fetch(self.mirror) == raw and self.identity(raw) == identity,
                    "Concurrent publication detected")
            self.asset(previous, "PATCH", backup)
            self.asset(staged["id"], "PATCH", self.name)
        except Exception:
            # A lost PATCH response may mean the change already took effect.
            # Never restore an older timestamp over a visible newer publication.
            assets = {a["name"]: a for a in self.metadata()["assets"]}
            if self.name not in assets and assets.get(backup, {}).get("id") == previous:
                self.asset(previous, "PATCH", self.name)
            if assets.get(pending, {}).get("id") == staged["id"]:
                self.asset(staged["id"], "DELETE")
            raise
        require(self.identity(candidate)["asset"] == staged["id"], "Replacement not confirmed")
        wait_for(self.download + self.name, candidate, 180, "GitHub")
        self.asset(previous, "DELETE")

    def publish(self, folder, force=False):
        raw = payload.read(folder / "previous.json")
        candidate = payload.read(folder / "candidate.json")
        identity = json.loads(payload.read(folder / "identity.json"))
        now = int(time.time())
        old = payload.authenticate(raw, self.product, self.trusted, now)
        new = payload.authenticate(candidate, self.product, self.trusted, now)
        payload.verify(old, new, force)
        require(now - new.document["timestamp"] < 3600, "Candidate too old")
        self.packages(new.document)
        self.replace(identity, raw, candidate)
        print(f"{self.name} {digest(candidate)}, expires {new.document['expires']}", flush=True)


def wait_for(url, expected, seconds, label):
    end = time.monotonic() + seconds
    while True:
        try:
            if fetch(url) == expected:
                print(f"{label}: verified {digest(expected)}", flush=True)
                return
        except (OSError, error.URLError):
            pass
        require(time.monotonic() < end, label + " did not converge")
        time.sleep(15 if seconds < 600 else 45)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["inspect", "publish", "mirror"])
    parser.add_argument("folder", type=Path)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    feed = Feed()
    if args.action == "inspect":
        print(feed.inspect(args.folder, args.force))
    elif args.action == "publish":
        feed.publish(args.folder, args.force)
    else:
        wait_for(feed.mirror, payload.read(args.folder / "candidate.json"), 2100, "Birch API")


if __name__ == "__main__":
    try:
        main()
    except error.HTTPError as exc:
        raise SystemExit(f"GitHub or mirror returned HTTP {exc.code}") from None
    except (OSError, error.URLError) as exc:
        raise SystemExit(f"Transport failed ({type(exc).__name__})") from None
