#!/usr/bin/env python3
"""Verify a signed AtlasOS publication and activate it on a local HTTPS origin."""
import argparse
import fcntl
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import publish
import repository


GENERATION = re.compile(r"([1-9][0-9]*)-[0-9a-f]{64}")


def check_current_signatures(metadata, key, work):
    # gpgv validates authenticity for a trusted keyring. The origin also
    # checks OpenPGP key expiry and revocation before serving the archive.
    with tempfile.TemporaryDirectory(prefix="gpg-", dir=work) as home:
        command = ["gpg", "--batch", "--no-options", "--homedir", home,
                   "--no-default-keyring", "--keyring", str(key.resolve()), "--status-fd", "1", "--verify"]
        for signature in ((metadata / "InRelease",), (metadata / "Release.gpg", metadata / "Release")):
            status = repository.run(*command, *signature).splitlines()
            flags = {line.split()[1] for line in status if line.startswith(b"[GNUPG:] ")}
            if b"VALIDSIG" not in flags or flags & {b"EXPKEYSIG", b"EXPSIG", b"REVKEYSIG",
                                                   b"KEYEXPIRED", b"SIGEXPIRED", b"KEYREVOKED"}:
                raise ValueError("Publication signature expired, revoked or invalid")


def signed_tree(source, target, channel, key, state):
    """Copy only regular archive files and verify the copied tree."""
    source = source.resolve(strict=True)
    suite = repository.identity(channel)["Suite"]
    metadata = Path("dists") / suite
    allowed = {metadata / name for name in ("Release", "Release.gpg", "InRelease")}
    allowed.update(metadata / name for name in (repository.INDEX, repository.INDEX.with_suffix(".gz")))
    expected_metadata = allowed.copy()
    for path in (source / "pool/main").glob("*/*.deb"):
        name = path.parent.name
        match = re.fullmatch(rf"{re.escape(name)}_(.+)_(all|amd64)\.deb", path.name)
        if name in repository.APPLICATIONS and match and repository.VERSION.fullmatch(match[1]):
            allowed.add(path.relative_to(source))
    if len(allowed) not in (len(expected_metadata) + 2, len(expected_metadata) + 3):
        raise ValueError("Unexpected number of archive artifacts")
    for relative in sorted(allowed):
        path = source / relative
        if path.resolve(strict=True) != path or not path.is_file():
            raise ValueError(f"Archive file must be regular and free of symbolic links: {relative}")
        maximum = 128 * 1024 * 1024 if path.suffix == ".deb" else 2 * 1024 * 1024
        with path.open("rb") as stream:
            data = stream.read(maximum + 1)
        if len(data) > maximum:
            raise ValueError(f"Archive file too large: {relative}")
        output = target / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(data)
    repository.verify(target, key, state, announce=False, channel=channel)
    check_current_signatures(target / metadata, key, state.parent)
    serial, digest = state.read_text().split()
    index = (target / metadata / repository.INDEX).read_bytes()
    expected = expected_metadata | {
        Path(repository.fields(stanza)["Filename"]) for stanza in index.strip().split(b"\n\n")
    }
    if expected != allowed:
        raise ValueError("Archive contains unexpected package files")
    manifest = "".join(f"{repository.digest((target / p).read_bytes())}  {p}\n"
                       for p in sorted(expected))
    supplied = source / "SHA256SUMS"
    if (supplied.resolve(strict=True) != supplied or not supplied.is_file()
            or supplied.stat().st_size != len(manifest.encode()) or supplied.read_text() != manifest):
        raise ValueError("Publication manifest does not match archive")
    (target / "SHA256SUMS").write_text(manifest)
    return int(serial), digest


def durable_tree(root):
    for directory, _, files in os.walk(root, topdown=False):
        for name in files:
            file = Path(directory) / name
            file.chmod(0o444)
            with file.open("rb") as stream:
                os.fsync(stream.fileno())
        Path(directory).chmod(0o755)
        sync_directory(directory)


def sync_directory(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def activate(root, channel, archive, key, *, testing_key=None, approved=None):
    root = root.resolve(strict=True)
    if channel == "stable" and (testing_key is None or not re.fullmatch(r"[0-9a-f]{64}", approved or "")):
        raise ValueError("Stable requires the Testing keyring and the approved Testing Release SHA-256")
    if channel == "stable" and publish.fingerprints(key) & publish.fingerprints(testing_key):
        raise ValueError("Stable and Testing must not share any signing key")
    with (root / ".publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        history = root / "releases" / channel
        history.mkdir(parents=True, exist_ok=True)
        current = root / channel
        generations = sorted(history.iterdir())
        if any(not GENERATION.fullmatch(path.name) or path.is_symlink() or not path.is_dir()
               for path in generations):
            raise ValueError("Unexpected release history layout")
        serials = {int(path.name.split("-", 1)[0]): path for path in generations}
        if len(serials) != len(generations):
            raise ValueError("Duplicate serial in release history")
        active = None
        if current.is_symlink():
            active = current.resolve(strict=True)
            if active not in generations:
                raise ValueError("Channel target is outside verified history")
        elif current.exists():
            raise ValueError("Channel target must be a symbolic link")
        with tempfile.TemporaryDirectory(prefix=".activate-", dir=root) as scratch:
            work = Path(scratch)
            staged = work / "archive"
            serial, release_digest = signed_tree(archive, staged, channel, key, work / "new.state")
            if channel == "stable":
                testing = (root / "testing").resolve(strict=True)
                _, verified_hash = signed_tree(testing, work / "testing", "testing", testing_key,
                                               work / "testing.state")
                if verified_hash != approved:
                    raise ValueError("Active Testing Release does not match approval")
                if publish.packages_in(work / "testing", "testing") != publish.packages_in(staged, channel):
                    raise ValueError("Stable packages are not byte-identical to approved Testing packages")
            destination = history / f"{serial}-{release_digest}"
            if serial < max(serials, default=0) or (serial in serials and serials[serial] != destination):
                raise ValueError("Release serial rollback or reuse")
            if serials:
                old_packages = publish.packages_in(serials[max(serials)], channel)
                new_packages = publish.packages_in(staged, channel)
                if not old_packages.keys() <= new_packages.keys():
                    raise ValueError("Publication removes a package from the active profile")
                for name, (version, digest) in new_packages.items():
                    if name not in old_packages:
                        continue
                    previous, previous_digest = old_packages[name]
                    if subprocess.run(["dpkg", "--compare-versions", version, "lt", previous]).returncode == 0:
                        raise ValueError(f"Package downgrade: {name}")
                    if version == previous and digest != previous_digest:
                        raise ValueError(f"Package version reused with different bytes: {name}")
            if destination.exists():
                signed_tree(destination, work / "existing", channel, key, work / "existing.state")
                if (destination / "SHA256SUMS").read_bytes() != (staged / "SHA256SUMS").read_bytes():
                    raise ValueError("Existing generation differs from the publication")
            else:
                durable_tree(staged)
                staged.rename(destination)
                sync_directory(history)
                sync_directory(history.parent)
            if current.resolve() != destination:
                next_link = work / "current"
                next_link.symlink_to(destination.relative_to(root))
                os.replace(next_link, current)
                sync_directory(root)
            return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("channel", choices=repository.CHANNELS)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--keyring", type=Path, required=True)
    parser.add_argument("--testing-keyring", type=Path)
    parser.add_argument("--approved-testing-release-sha256")
    args = parser.parse_args()
    try:
        print(activate(args.root, args.channel, args.archive, args.keyring,
                       testing_key=args.testing_keyring, approved=args.approved_testing_release_sha256))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
