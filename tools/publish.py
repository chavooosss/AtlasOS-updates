#!/usr/bin/env python3
"""Prepare a verified publication tree using an operator-supplied signer."""
import argparse
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import repository


def fingerprints(keyring):
    with tempfile.TemporaryDirectory(prefix="atlasos-public-keys-") as home:
        output = subprocess.check_output(
            ["gpg", "--batch", "--no-options", "--homedir", home, "--with-colons",
             "--show-keys", keyring], text=True)
    result = set()
    for line in output.splitlines():
        columns = line.split(":")
        if columns[0] == "fpr":
            result.add(columns[9])
    if not result:
        raise ValueError("No OpenPGP fingerprints in the supplied public keyring")
    return result


def packages_in(repo, channel):
    release = repo / "dists" / repository.identity(channel)["Suite"]
    stanzas = (release / repository.INDEX).read_bytes().strip().split(b"\n\n")
    return {meta["Package"]: (meta["Version"], meta["SHA256"])
            for meta in (repository.fields(stanza) for stanza in stanzas)}


def inspect(packages, updater, *, applications=False):
    allowed = repository.APPLICATIONS if applications else repository.ALLOWED
    inventory = {}
    material_control = None
    shell_control = None
    for path in packages:
        meta = repository.fields(repository.run("dpkg-deb", "-f", path))
        name = meta["Package"]
        if (name not in allowed or name in inventory or meta["Architecture"] != "all"
                or not repository.VERSION.fullmatch(meta["Version"])):
            raise ValueError("Unexpected AtlasOS package identity")
        inventory[name] = (meta["Version"], repository.digest(path.read_bytes()))
        if name == "atlasos-shell":
            shell_control = meta
        elif name == "atlasos-materials":
            material_control = meta
    if set(inventory) != allowed:
        raise ValueError("The exact AtlasOS package set is required")
    if applications and inventory["atlasos-updater"][0] != updater:
        raise ValueError("Published updater version does not match the Shell dependency target")
    if any(material_control.get(key) for key in (
            "Depends", "Pre-Depends", "Breaks", "Conflicts", "Replaces", "Provides")):
        raise ValueError("Materials dependency or replacement policy changed")
    deps = shell_control.get("Depends", "").split(", ")
    if f"atlasos-updater (= {updater})" not in deps:
        raise ValueError("Shell needs a different preinstalled atlasos-updater version")
    for clause in deps:
        match = re.fullmatch(r"atlasos-materials \((>=|>>|=|<<|<=) ([^ )]+)\)", clause)
        if clause.startswith("atlasos-materials") and (not match or subprocess.run(
                ["dpkg", "--compare-versions", inventory["atlasos-materials"][0], *match.groups()]
        ).returncode):
            raise ValueError("Materials version violates the shell dependency")
    return inventory


def publish(args):
    if args.output.exists() or args.output.is_symlink():
        raise ValueError("Publication directory already exists")
    if not repository.VERSION.fullmatch(args.updater_version):
        raise ValueError("Expected a packaged AtlasOS updater version")
    applications = getattr(args, "applications", False)
    inventory = inspect(args.packages, args.updater_version, applications=applications)
    keys = fingerprints(args.keyring)
    if args.channel == "stable":
        if not (args.testing_repo and args.testing_key and args.approved_release_sha256):
            raise ValueError("Stable requires a tested archive, its public key and an explicitly approved Release hash")
        if keys & fingerprints(args.testing_key):
            raise ValueError("Stable and Testing must not share any signing key")
    with tempfile.TemporaryDirectory(prefix=".atlas-release-", dir=args.output.parent) as scratch:
        work = Path(scratch)
        if args.channel == "stable":
            testing = work / "testing"
            shutil.copytree(args.testing_repo, testing)
            repository.verify(testing, args.testing_key, work / "tested", announce=False)
            release = testing / "dists" / repository.SUITE / "Release"
            if repository.digest(release.read_bytes()) != args.approved_release_sha256:
                raise ValueError("Testing Release is not the approved release")
            if packages_in(testing, "testing") != inventory:
                raise ValueError("Stable requires byte-identical approved Testing artifacts")
        state = work / "publication-state"
        if args.previous_repo:
            repository.verify(args.previous_repo, args.keyring, state, announce=False, channel=args.channel)
            if args.serial <= int(state.read_text().split()[0]):
                raise ValueError("Publication serial must strictly increase")
            previous = packages_in(args.previous_repo, args.channel)
            if not previous.keys() <= inventory.keys():
                raise ValueError("Publication removes a package from the previous profile")
            for name, (old, old_sha) in previous.items():
                new, new_sha = inventory[name]
                if subprocess.run(["dpkg", "--compare-versions", new, "lt", old]).returncode == 0:
                    raise ValueError(f"Package downgrade: {name}")
                if old == new and old_sha != new_sha:
                    raise ValueError(f"Different bytes reuse the same package version: {name}")
        staged = work / "publication"
        repository.build(staged, args.packages, args.serial, args.signer,
                         channel=args.channel, notes=args.notes, applications=applications)
        repository.verify(staged, args.keyring, state, announce=False, channel=args.channel)
        if packages_in(staged, args.channel) != inventory:
            raise ValueError("Package bytes changed during publication")
        manifest = "\n".join(f"{repository.digest(path.read_bytes())}  {path.relative_to(staged)}"
                             for path in sorted(staged.rglob("*")) if path.is_file())
        (staged / "SHA256SUMS").write_text(manifest + "\n")
        staged.rename(args.output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("channel", choices=repository.CHANNELS)
    parser.add_argument("output", type=Path)
    parser.add_argument("serial", type=int)
    parser.add_argument("signer", help="Existing signer fingerprint available to GnuPG")
    parser.add_argument("packages", type=Path, nargs="+")
    parser.add_argument("--applications", action="store_true",
                        help="Publish the explicitly versioned three-package archive")
    parser.add_argument("--keyring", type=Path, required=True)
    parser.add_argument("--updater-version", required=True)
    parser.add_argument("--notes", required=True)
    history = parser.add_mutually_exclusive_group(required=True)
    history.add_argument("--previous-repo", type=Path)
    history.add_argument("--first-release", action="store_true")
    parser.add_argument("--testing-repo", type=Path)
    parser.add_argument("--testing-key", type=Path)
    parser.add_argument("--approved-release-sha256")
    args = parser.parse_args()
    try:
        publish(args)
    except (KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
