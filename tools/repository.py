"""Build and verify a local AtlasOS Testing archive."""
import argparse
import gzip
import fcntl
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime, parsedate_to_datetime
from pathlib import Path

SUITE = "resolute-atlasos-testing"
CHANNELS = {"testing": ("AtlasOS Testing", SUITE),
            "stable": ("AtlasOS Stable", "resolute-atlasos-stable")}
INDEX = Path("main/binary-amd64/Packages")
RELEASE_FORMAT = "X-AtlasOS-Release-Format"
DETACHED_FORMAT = "detached-v1"
ALLOWED = frozenset({"atlasos-shell", "atlasos-materials"})
APPLICATIONS = ALLOWED | {"atlasos-updater"}
PACKAGE_PROFILE = "X-AtlasOS-Package-Profile"
APPLICATION_PROFILE = "applications-v2"


IDENTITY = {"Origin": "AtlasOS", "Label": "AtlasOS Testing", "Suite": SUITE,
            "Codename": SUITE, "Architectures": "amd64", "Components": "main"}
VERSION = re.compile(r"0\.6\.5\+atlasos\.[1-9][0-9]*")


def package_set(header):
    profile = header.get(PACKAGE_PROFILE)
    if profile is None:
        return ALLOWED
    if profile == APPLICATION_PROFILE and header.get(RELEASE_FORMAT) == DETACHED_FORMAT:
        return APPLICATIONS
    raise ValueError("Unknown AtlasOS package profile")


def identity(channel):
    label, suite = CHANNELS[channel]
    return {**IDENTITY, "Label": label, "Suite": suite, "Codename": suite}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(*args):
    return subprocess.check_output(args)


def fields(data):
    result = {}
    for line in data.decode().splitlines():
        if line and not line[0].isspace():
            key, value = line.split(":", 1)
            if key in result:
                raise ValueError(f"Duplicate field: {key}")
            result[key] = value.strip()
    return result


def check_release_files(release_dir, key, signed, *, detached):
    release = release_dir / "Release"
    if signed != release.read_bytes():
        raise ValueError("Release does not match InRelease")
    if detached:
        run("gpgv", "--keyring", str(key.resolve()), release_dir / "Release.gpg", release)


def build(output, packages, serial, signer, expiry_hours=168, date_offset=0, *, channel="testing", notes="", applications=False):
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".atlas-archive-", dir=output.parent) as scratch:
        work = Path(scratch)
        archive = work / "archive"
        write_archive(archive, packages, serial, signer, expiry_hours, date_offset, channel, notes, applications)
        release_dir = archive / "dists" / identity(channel)["Suite"]
        key = work / "signer.gpg"
        public_key = run("gpg", "--batch", "--export-options", "export-minimal", "--export", signer)
        if not public_key:
            raise ValueError("Signing public key export is empty")
        key.write_bytes(public_key)
        signed = run("gpgv", "--keyring", str(key.resolve()), "--output", "-", release_dir / "InRelease")
        check_release_files(release_dir, key, signed, detached=True)
        if output.exists() or output.is_symlink():
            raise FileExistsError(output)
        archive.rename(output)


def write_archive(output, packages, serial, signer, expiry_hours, date_offset, channel, notes, applications):
    notes = notes.strip(" \t")
    if (any(ord(char) < 32 or char in "\x7f\x85\u2028\u2029" for char in notes)
            or len(notes.encode("utf-8")) > 1000):
        raise ValueError("Release notes must fit on one line (1000 UTF-8 bytes)")
    notes = notes.strip()
    if not 1 <= expiry_hours <= 168:
        raise ValueError("Invalid release validity period")
    expected_identity = identity(channel)
    allowed = APPLICATIONS if applications else ALLOWED
    entries = []
    seen = set()
    for path in packages:
        control = run("dpkg-deb", "-f", path).strip()
        meta = fields(control)
        name, version, arch = (meta[key] for key in ("Package", "Version", "Architecture"))
        if name not in allowed or name in seen or arch not in ({"all"} if applications else {"all", "amd64"}) or not VERSION.fullmatch(version):
            raise ValueError(f"Package is not allowed: {name} {version} {arch}")
        seen.add(name)
        data = path.read_bytes()
        dest = Path("pool/main") / name / f"{name}_{version}_{arch}.deb"
        entries.append((dest, data, control))
    if seen != allowed or serial <= 0:
        raise ValueError("Expected the exact AtlasOS package set and a positive release serial")
    output.mkdir(parents=True, exist_ok=False)
    release_dir = output / "dists" / expected_identity["Suite"]
    index = release_dir / INDEX
    index.parent.mkdir(parents=True)
    stanzas = []
    for dest, data, control in sorted(entries):
        target = output / dest
        target.parent.mkdir(parents=True)
        target.write_bytes(data)
        stanzas.append(control + f"\nFilename: {dest}\nSize: {len(data)}\nSHA256: {digest(data)}\n".encode())
    raw = b"\n".join(stanzas)
    index.write_bytes(raw)
    index.with_suffix(".gz").write_bytes(gzip.compress(raw, mtime=0))
    now = datetime.now(timezone.utc) + timedelta(hours=date_offset)
    header = {**expected_identity, "Description": f"AtlasOS 0.6.5 {channel}",
              RELEASE_FORMAT: DETACHED_FORMAT,
              "Version": "0.6.5", "NotAutomatic": "yes", "ButAutomaticUpgrades": "yes",
              "Date": format_datetime(now, usegmt=True),
              "Valid-Until": format_datetime(now + timedelta(hours=expiry_hours), usegmt=True),
              "X-AtlasOS-Release-Serial": str(serial)}
    if applications:
        header[PACKAGE_PROFILE] = APPLICATION_PROFILE
    if notes:
        header["X-AtlasOS-Notes"] = notes
    release = release_dir / "Release"
    lines = [f"{key}: {value}" for key, value in header.items()] + ["SHA256:"]
    for path in [index, index.with_suffix(".gz")]:
        data = path.read_bytes()
        lines.append(f" {digest(data)} {len(data)} {path.relative_to(release_dir)}")
    release.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    gpg = ["gpg", "--batch", "--local-user", signer, "--digest-algo", "SHA256"]
    subprocess.run([*gpg, "--output", str(release_dir / "InRelease"),
                    "--clearsign", str(release)], check=True)
    subprocess.run([*gpg, "--no-textmode", "--armor", "--output", str(release_dir / "Release.gpg"),
                    "--detach-sign", str(release)], check=True)


def verify_locked(repo, key, state, announce, channel, fetch):
    expected_identity = identity(channel)
    release_dir = repo / "dists" / expected_identity["Suite"]
    if fetch:
        fetch(release_dir / "InRelease", 128 * 1024)
    signed = run("gpgv", "--keyring", str(key.resolve()), "--output", "-", release_dir / "InRelease")
    header = fields(signed)
    allowed = package_set(header)
    release_format = header.get(RELEASE_FORMAT)
    if release_format not in (None, DETACHED_FORMAT):
        raise ValueError("Unknown AtlasOS Release signature format")
    if any(header.get(k) != v for k, v in expected_identity.items()):
        raise ValueError("Unexpected archive identity")
    current = datetime.now(timezone.utc)
    date = parsedate_to_datetime(header["Date"])
    expiry = parsedate_to_datetime(header["Valid-Until"])
    if not date <= current < expiry or expiry - date > timedelta(days=7):
        raise ValueError("Expired or invalid metadata dates")
    serial = int(header["X-AtlasOS-Release-Serial"])
    if serial <= 0:
        raise ValueError("Invalid release serial")
    fingerprint = digest(signed)
    if state.exists():
        last, last_digest = state.read_text().split()
        if serial < int(last) or (serial == int(last) and fingerprint != last_digest):
            raise ValueError("Release replay or serial reuse")
    detached = release_format == DETACHED_FORMAT
    if fetch and detached:
        fetch(release_dir / "Release", 128 * 1024)
        fetch(release_dir / "Release.gpg", 128 * 1024)
    elif fetch:
        (release_dir / "Release").write_bytes(signed)
    check_release_files(release_dir, key, signed, detached=detached or (release_dir / "Release.gpg").exists())
    expected = {}
    for line in signed.decode().split("\nSHA256:\n", 1)[1].splitlines():
        sha, size, path = line.split()
        if path in expected:
            raise ValueError("Duplicate index")
        expected[path] = (sha, int(size))
    if set(expected) != {str(INDEX), str(INDEX.with_suffix(".gz"))}:
        raise ValueError("Unexpected index set")
    for path, (sha, size) in expected.items():
        if not re.fullmatch(r"[0-9a-f]{64}", sha) or not 0 < size <= 2 * 1024 * 1024:
            raise ValueError("Index size or digest invalid")
        if fetch:
            fetch(release_dir / path, size)
        data = (release_dir / path).read_bytes()
        if len(data) != size or digest(data) != sha:
            raise ValueError("Index integrity failure")
    raw = (release_dir / INDEX).read_bytes()
    with gzip.open(release_dir / INDEX.with_suffix(".gz"), "rb") as compressed:
        decompressed = compressed.read(len(raw) + 1)
    if decompressed != raw:
        raise ValueError("Compressed index disagrees")
    seen = set()
    for stanza in raw.strip().split(b"\n\n"):
        meta = fields(stanza)
        name, version, arch = (meta[k] for k in ("Package", "Version", "Architecture"))
        if name not in allowed or name in seen or arch not in ({"all"} if allowed == APPLICATIONS else {"amd64", "all"}) or not VERSION.fullmatch(version):
            raise ValueError(f"Disallowed package: {name}")
        seen.add(name)
        filename = f"pool/main/{name}/{name}_{version}_{arch}.deb"
        if meta["Filename"] != filename:
            raise ValueError("Unexpected package path")
        size = int(meta["Size"])
        if not 0 < size <= 128 * 1024 * 1024 or not re.fullmatch(r"[0-9a-f]{64}", meta["SHA256"]):
            raise ValueError("Package size or digest invalid")
        if fetch:
            fetch(repo / filename, size)
        data = (repo / filename).read_bytes()
        if len(data) != size or digest(data) != meta["SHA256"]:
            raise ValueError(f"Package integrity failure: {name}")
        control = fields(run("dpkg-deb", "-f", repo / filename))
        if any(control.get(field) != meta[field] for field in ("Package", "Version", "Architecture")):
            raise ValueError(f"Package control metadata disagrees: {name}")
    if seen != allowed:
        raise ValueError("Missing packages")
    with tempfile.NamedTemporaryFile(mode="w", dir=state.parent, delete=False) as temp:
        temp.write(f"{serial} {fingerprint}\n")
        temp.flush()
        os.fsync(temp.fileno())
    os.replace(temp.name, state)
    fd = os.open(state.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    if announce:
        print(f"Verified release serial {serial}, {len(seen)} packages")
    return header.get(PACKAGE_PROFILE)



def verify(repo, key, state, *, announce=True, channel="testing", fetch=None):
    # The caller provisions a durable directory writable only by the updater.
    with state.with_name(state.name + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return verify_locked(repo, key, state, announce, channel, fetch)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("build")
    create.add_argument("output", type=Path)
    create.add_argument("serial", type=int)
    create.add_argument("signer")
    create.add_argument("packages", nargs=2, type=Path)
    create.add_argument("--expiry-hours", type=int, default=168)
    create.add_argument("--date-offset", type=int, default=0)
    check = commands.add_parser("verify")
    for argument in ("repo", "key", "state"):
        check.add_argument(argument, type=Path)
    args = parser.parse_args()
    try:
        if args.command == "build":
            build(args.output, args.packages, args.serial, args.signer, args.expiry_hours, args.date_offset)
        else:
            verify(args.repo, args.key, args.state)
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")
