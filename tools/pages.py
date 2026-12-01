#!/usr/bin/env python3
"""Assemble and probe a static Pages site from externally signed AtlasOS releases."""
import argparse
import json
import re
import subprocess
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

import activate
import publish
import repository

MAX_SITE_BYTES = 500_000_000
MAX_GENERATIONS = 32
DIGEST = re.compile(r"[a-f0-9]{64}")


def input_path(root, value, *, directory=False):
    relative = Path(value)
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise ValueError("Expected a relative input path inside the release repository")
    candidate = root / relative
    if (candidate.resolve(strict=True) != candidate
            or not (candidate.is_dir() if directory else candidate.is_file())):
        raise ValueError(f"Input must be a regular file or directory without symlinks: {relative}")
    return candidate


def public_keyring(path):
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("Public keyring is too large")
    with tempfile.TemporaryDirectory(prefix="atlas-pages-openpgp-") as home:
        listing = repository.run("gpg", "--batch", "--no-options", "--homedir", home,
                                 "--with-colons", "--show-keys", path)
    if any(row.split(b":", 1)[0] in {b"sec", b"ssb"} for row in listing.splitlines()):
        raise ValueError("Secret key material is forbidden")
    return publish.fingerprints(path)


def ensure_forward(previous, candidate):
    if not previous.keys() <= candidate.keys():
        raise ValueError("Publisher removed a package from the channel")
    for name, (version, digest) in previous.items():
        new_version, new_digest = candidate[name]
        if subprocess.run(["dpkg", "--compare-versions", new_version, "lt", version]).returncode == 0:
            raise ValueError(f"Package downgrade: {name}")
        if new_version == version and new_digest != digest:
            raise ValueError(f"Package version reused with different bytes: {name}")


def assemble(manifest, output):
    manifest = manifest.resolve(strict=True)
    config = json.loads(manifest.read_text())
    if set(config) != {"keyrings", "releases"}:
        raise ValueError("Invalid publication manifest")
    channels = {entry["channel"] for entry in config["releases"]}
    if ("testing" not in channels or not channels <= set(repository.CHANNELS)
            or set(config["keyrings"]) != channels):
        raise ValueError("Expected public keyrings for the published channels only")
    if not 1 <= len(config["releases"]) <= MAX_GENERATIONS:
        raise ValueError("Expected between 1 and 32 approved live generations")
    root = manifest.parent
    keys = {}
    for channel, key in config["keyrings"].items():
        if set(key) != {"path", "sha256"} or not DIGEST.fullmatch(key["sha256"]):
            raise ValueError("The operator approval must pin both public keyring hashes")
        path = input_path(root, key["path"])
        if path.stat().st_size > 1024 * 1024 or repository.digest(path.read_bytes()) != key["sha256"]:
            raise ValueError("Public keyring digest mismatch")
        keys[channel] = path
    fingerprints = {channel: public_keyring(path) for channel, path in keys.items()}
    if fingerprints["testing"] & fingerprints.get("stable", set()):
        raise ValueError("Testing and Stable must not share signing keys")
    output = output.absolute()
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    with tempfile.TemporaryDirectory(prefix=".atlas-pages-", dir=output.parent) as scratch:
        work = Path(scratch)
        site = work / "site"
        releases = {}
        for number, entry in enumerate(config["releases"]):
            channel, expected = entry["channel"], entry["release_sha256"]
            if channel not in keys or not DIGEST.fullmatch(expected):
                raise ValueError("Invalid signed release authorization")
            fields = {"channel", "archive", "release_sha256"}
            if channel == "stable":
                fields.add("approved_testing_release_sha256")
            if set(entry) != fields:
                raise ValueError("Unexpected publication approval fields")
            source = input_path(root, entry["archive"], directory=True)
            staged = work / f"release-{number}"
            serial, digest = activate.signed_tree(source, staged, channel, keys[channel], work / f"state-{number}")
            if digest != expected or (channel, serial) in releases:
                raise ValueError("Release digest mismatch or duplicate channel serial")
            endpoint = f"releases/{channel}/{serial}-{digest}"
            metadata = staged / "dists" / repository.identity(channel)["Suite"] / "Release"
            header = repository.fields(metadata.read_bytes())
            if repository.package_set(header) != repository.APPLICATIONS:
                raise ValueError("Pages publication requires the approved three-application profile")
            item = {"channel": channel, "serial": serial, "release_sha256": digest,
                    "path": endpoint, "valid_until": header["Valid-Until"],
                    "notes": header.get("X-AtlasOS-Notes", "")}
            inventory = publish.packages_in(staged, channel)
            releases[channel, serial] = (item, inventory, entry.get("approved_testing_release_sha256"))
            destination = site / endpoint
            destination.parent.mkdir(parents=True, exist_ok=True)
            staged.rename(destination)

        testing = {item["release_sha256"]: packages for item, packages, _ in releases.values()
                   if item["channel"] == "testing"}
        previous = {}
        history = []
        for item, packages, approval in (releases[key] for key in sorted(releases)):
            channel = item["channel"]
            ensure_forward(previous.get(channel, {}), packages)
            previous[channel] = packages
            if channel == "stable":
                if approval not in testing or testing[approval] != packages:
                    raise ValueError("Stable does not match the explicitly approved Testing package bytes")
                item["approved_testing_release_sha256"] = approval
            item["packages"] = {name: {"version": version, "sha256": digest}
                                for name, (version, digest) in sorted(packages.items())}
            history.append(item)

        (site / ".nojekyll").touch()
        (site / "index.html").write_text(
            '<!doctype html><html lang="tr"><meta charset="utf-8"><title>AtlasOS güncellemeleri</title>'
            '<h1>AtlasOS güncellemeleri</h1><p><a href="history.json">İmzalı yayınların envanteri</a></p></html>\n',
            encoding="utf-8")
        (site / "history.json").write_text(json.dumps(history, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if sum(path.stat().st_size for path in site.rglob("*") if path.is_file()) > MAX_SITE_BYTES:
            raise ValueError("Pages site exceeds AtlasOS's 500 MB budget")
        if output.exists() or output.is_symlink():
            raise FileExistsError(output)
        site.rename(output)
    return len(history)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        return None


def probe(site, base):
    """Compare served bytes to a locally verified Pages staging tree."""
    location = urllib.parse.urlsplit(base)
    if (location.scheme != "https" or not location.hostname or location.username is not None
            or location.query or location.fragment):
        raise ValueError("Use the direct HTTPS project Pages URL")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    checked = 0
    for path in sorted(site.rglob("*")):
        if path.is_symlink():
            raise ValueError("Probe requires a regular staging tree")
        if not path.is_file() or path.name == ".nojekyll":
            continue
        relative = path.relative_to(site).as_posix()
        url = base.rstrip("/") + "/" + urllib.parse.quote(relative, safe="/")
        expected = path.read_bytes()
        with opener.open(url, timeout=15) as response:
            if response.status != 200 or response.read(len(expected) + 1) != expected:
                raise ValueError(f"HTTPS response differs: {relative}")
            print(f"{relative} {repository.digest(expected)} "
                  f"(Cache-Control: {response.headers.get('Cache-Control', 'unspecified')})")
        checked += 1
    if not checked:
        raise ValueError("Nothing to probe")
    return checked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("assemble")
    build.add_argument("manifest", type=Path)
    build.add_argument("output", type=Path)
    check = commands.add_parser("probe")
    check.add_argument("site", type=Path)
    check.add_argument("base")
    args = parser.parse_args()
    try:
        result = assemble(args.manifest, args.output) if args.command == "assemble" else probe(args.site, args.base)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")
    print(f"Verified items: {result}")


if __name__ == "__main__":
    main()
