#!/usr/bin/env python3
"""Generate initial deployment files from an independently obtained public key."""
import argparse
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import repository


def prepare(args):
    url = urlsplit(args.endpoint)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.password is not None or url.query or url.fragment
            or not re.fullmatch(r"/[A-Za-z0-9_./+-]*", url.path or "/")
            or any(part in {".", ".."} for part in url.path.split("/"))):
        raise ValueError("An HTTPS endpoint without redirects or credentials is required")
    with tempfile.TemporaryDirectory(prefix="atlasos-bootstrap-") as scratch:
        state = Path(scratch) / "baseline"
        key = Path(scratch) / "public.gpg"
        shutil.copyfile(args.keyring, key)
        repository.verify(args.archive, key, state, announce=False, channel=args.channel)
        serial, release_hash = state.read_text().split()
        if args.release_sha256 != release_hash:
            raise ValueError("Archive does not match the independently approved Release hash")
        args.output.mkdir(mode=0o700)
        key_name = f"atlasos-{args.channel}.gpg"
        shutil.copyfile(key, args.output / key_name)
        name = "atlas-stable-release" if args.channel == "stable" else "atlas-release"
        for filename in (name, name + ".seal"):
            (args.output / filename).write_text(state.read_text())
        (args.output / f"atlas-{args.channel}.json").write_text(json.dumps({
            "channel": args.channel,
            "repository": args.endpoint,
            "keyring": f"/usr/share/keyrings/{key_name}",
            "minimum_serial": int(serial),
            "minimum_release_sha256": release_hash,
        }, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("channel", choices=repository.CHANNELS)
    parser.add_argument("archive", type=Path)
    parser.add_argument("keyring", type=Path)
    parser.add_argument("release_sha256")
    parser.add_argument("endpoint")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        prepare(args)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
