import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import deployed
import enrollment
import pages
import repository

DEVICE = "d" * 64
SCOPE = "test-pilot"
SUITE = "dists/resolute-atlasos-testing"


class PagesAssembleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory(prefix="atlas-pages-tests-")
        cls.addClassCleanup(scratch.cleanup)
        cls.fixtures = Path(scratch.name)
        key_home = cls.fixtures / "gnupg"
        key_home.mkdir(mode=0o700)
        cls.env = {**os.environ, "GNUPGHOME": str(key_home)}
        cls.gpg = ["gpg", "--batch", "--no-options", "--homedir", str(key_home)]
        cls.keys = {}
        for role in ("archive", "device", "policy"):
            name = f"Pages regression {role} <{role}@example.invalid>"
            cls.run_gpg("--pinentry-mode", "loopback", "--passphrase", "",
                        "--quick-generate-key", name, "ed25519", "sign", "0")
            listing = cls.run_gpg("--with-colons", "--list-keys", name)
            fingerprint = next(line.split(":")[9] for line in listing.decode("ascii").splitlines()
                               if line.startswith("fpr:"))
            key = cls.run_gpg("--export", fingerprint)
            cls.keys[role] = fingerprint, enrollment.digest(key)
            (cls.fixtures / f"{role}.gpg").write_bytes(key)

        # Reuse published DEB bytes. Only the synthetic archive metadata and
        # enrollment documents are generated with the three temporary test keys.
        versions = ("0.6.5+atlasos.20", "0.6.5+atlasos.21", "0.6.5+atlasos.39")
        cls.targets = {}
        cls.releases = {}
        with patch.dict(os.environ, {"GNUPGHOME": str(key_home)}):
            for serial, installed in enumerate(versions, start=3):
                packages = sorted((ROOT / f"signed/testing-{serial - 2}/pool/main").glob("*/*.deb"))
                if len(packages) != len(enrollment.PACKAGES):
                    raise RuntimeError("Published Testing package fixtures are incomplete")
                targets = {}
                for deb in packages:
                    info = repository.fields(repository.run("dpkg-deb", "-f", deb))
                    targets[info["Package"]] = {
                        "installed": installed, "target": info["Version"],
                        "architecture": info["Architecture"], "size": deb.stat().st_size,
                        "sha256": cls.sha(deb),
                    }
                cls.targets[serial] = targets
                relative = Path(f"signed/testing-{serial}")
                archive = cls.fixtures / relative
                repository.build(archive, packages, serial, cls.keys["archive"][0], applications=True)
                files = sorted(path for path in archive.rglob("*") if path.is_file())
                sums = archive / "SHA256SUMS"
                sums.write_text("".join(f"{cls.sha(p)}  {p.relative_to(archive).as_posix()}\n" for p in files))
                cls.releases[serial] = {
                    "channel": "testing", "archive": relative.as_posix(),
                    "release_sha256": cls.sha(archive / SUITE / "Release"),
                    "archive_manifest_sha256": cls.sha(sums),
                }

    @classmethod
    def run_gpg(cls, *args):
        return subprocess.run([*cls.gpg, *args], env=cls.env, check=True, capture_output=True).stdout

    @staticmethod
    def sha(path):
        return enrollment.digest(path.read_bytes())

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=self.fixtures)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.now = int(time.time())
        for role in self.keys:
            shutil.copyfile(self.fixtures / f"{role}.gpg", self.root / f"{role}.gpg")
        shutil.copytree(self.fixtures / "signed", self.root / "signed", copy_function=os.link)

    def keyring(self, role):
        return {"path": f"{role}.gpg", "sha256": self.keys[role][1]}

    def sign(self, path, payload, role):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, sort_keys=True) + "\n")
        signature = path.with_suffix(".json.sig")
        self.run_gpg("--yes", "--local-user", self.keys[role][0],
                     "--output", str(signature), "--detach-sign", str(path))
        return {"path": path.relative_to(self.root).as_posix(), "sha256": self.sha(path),
                "signature_sha256": self.sha(signature), "sequence": payload["sequence"]}

    def publication(self, serial, sequence, *, mutate=None):
        base = self.root / "signed/enrollment/testing"
        release = self.releases[serial]["release_sha256"]
        common = {"schema": 1, "channel": "testing", "issued": self.now - 1,
                  "expires": self.now + 1800, "sequence": sequence}
        linked = {"serial": serial, "release_sha256": release}
        payloads = {
            "catalog": common | linked,
            "policy": common | linked | {
                "scope": SCOPE, "packages": self.targets[serial],
                "installed_controls": {"atlasos-shell.conffiles": "c" * 64},
            },
            "device": common | {"device": DEVICE, "status": "active", "scope": SCOPE,
                                "minimum_serial": serial},
        }
        if mutate is not None:
            role, changes = mutate
            payloads[role].update(changes)
        policy_path = base / "policy.json"
        policy = self.sign(policy_path, payloads["policy"], "policy")
        canonical = base / "policies" / f"{policy['sha256']}.json"
        canonical.parent.mkdir(exist_ok=True)
        policy_path.replace(canonical)
        policy_path.with_suffix(".json.sig").replace(canonical.with_suffix(".json.sig"))
        policy["path"] = canonical.relative_to(self.root).as_posix()
        catalog = self.sign(base / "current.json", payloads["catalog"] | {"policy_sha256": policy["sha256"]}, "policy")
        grant = self.sign(base / f"devices/{DEVICE}.json", payloads["device"], "device")
        grant.update({field: payloads["device"][field] for field in ("status", "scope", "minimum_serial")})
        return {
            "schema": 2, "keyrings": {"testing": self.keyring("archive")},
            "releases": [self.releases[number] for number in range(3, serial + 1)],
            "enrollment": {
                "serial": serial, "release_sha256": release,
                "keyrings": {role: self.keyring(role) for role in ("device", "policy")},
                "installed": {name: entry["installed"] for name, entry in self.targets[serial].items()},
                "catalog": catalog, "policy": policy, "devices": {DEVICE: grant},
            },
        }

    def deployed_baseline(self, manifest):
        sums = {row["archive"]: (self.root / row["archive"] / "SHA256SUMS").read_bytes()
                for row in manifest["releases"]}
        return manifest, sums

    def run_assemble(self, manifest, baseline, label, *, error=None):
        path = self.root / "publication.json"
        path.write_text(json.dumps(manifest) + "\n")
        output = self.root / label
        argv = ["pages.py", "assemble", str(path), str(output), "--deployed-baseline"]
        stdout, stderr = io.StringIO(), io.StringIO()
        with (patch.dict(enrollment.KEYS, self.keys),
              patch.dict(os.environ, {"GNUPGHOME": self.env["GNUPGHOME"]}),
              patch.object(deployed, "load", return_value=baseline) as load,
              patch.object(sys, "argv", argv),
              contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr)):
            if error is None:
                pages.main()
                self.assertIn(f"Verified items: {len(manifest['releases'])}", stdout.getvalue())
            else:
                with self.assertRaises(SystemExit) as failure:
                    pages.main()
                self.assertEqual(failure.exception.code, 1)
                self.assertIn(error, stderr.getvalue())
                self.assertFalse(output.exists())
            load.assert_called_once_with()
        return output

    def first_publication(self):
        manifest = self.publication(3, 1)
        output = self.run_assemble(manifest, ({"keyrings": manifest["keyrings"], "releases": []}, {}),
                                   "first")
        return manifest, output

    def active_sequence(self, output):
        base = output / "enrollment/v1/testing"
        catalog = json.loads((base / "current.json").read_bytes())
        policy = json.loads((base / f"policies/{catalog['policy_sha256']}.json").read_bytes())
        grant = json.loads((base / f"devices/{DEVICE}.json").read_bytes())
        return tuple(row["sequence"] for row in (catalog, policy, grant))

    def test_first_enrollment_accepts_sequence_one(self):
        _, output = self.first_publication()
        self.assertEqual(self.active_sequence(output), (1, 1, 1))

    def test_first_enrollment_rejects_sequence_two(self):
        candidate = self.publication(3, 2)
        self.run_assemble(candidate, ({"keyrings": candidate["keyrings"], "releases": []}, {}),
                          "rejected", error="Initial enrollment sequences must be one")

    def test_series_three_to_four_renews_existing_enrollment(self):
        previous, _ = self.first_publication()
        candidate = self.publication(4, 2)
        output = self.run_assemble(candidate, self.deployed_baseline(previous), "renewed")
        self.assertEqual(self.active_sequence(output), (2, 2, 2))

    def test_series_four_to_five_renews_existing_enrollment(self):
        first, _ = self.first_publication()
        previous = self.publication(4, 2)
        self.run_assemble(previous, self.deployed_baseline(first), "second")
        candidate = self.publication(5, 3)
        output = self.run_assemble(candidate, self.deployed_baseline(previous), "third")
        self.assertEqual(self.active_sequence(output), (3, 3, 3))

    def test_changed_document_cannot_reuse_sequence(self):
        previous = self.publication(4, 2)
        for role in ("catalog", "policy", "device"):
            with self.subTest(role=role):
                candidate = self.publication(5, 3, mutate=(role, {"sequence": 2}))
                self.run_assemble(candidate, self.deployed_baseline(previous),
                                  "rejected", error="Enrollment sequence replay")

    def test_old_document_sequence_is_rejected(self):
        previous = self.publication(4, 2)
        for role in ("catalog", "policy", "device"):
            with self.subTest(role=role):
                candidate = self.publication(5, 3, mutate=(role, {"sequence": 1}))
                self.run_assemble(candidate, self.deployed_baseline(previous),
                                  "rejected", error="Enrollment sequence replay")

    def test_grant_for_a_different_device_is_rejected(self):
        previous = self.publication(3, 1)
        candidate = self.publication(4, 2, mutate=("device", {"device": "e" * 64}))
        self.run_assemble(candidate, self.deployed_baseline(previous),
                          "rejected", error="Device file does not match approval")

    def test_expired_signed_document_is_rejected(self):
        previous = self.publication(3, 1)
        for role in ("catalog", "policy", "device"):
            with self.subTest(role=role):
                candidate = self.publication(4, 2, mutate=(role, {
                    "issued": self.now - 120, "expires": self.now - 1,
                }))
                self.run_assemble(candidate, self.deployed_baseline(previous),
                                  "rejected", error="Bad enrollment channel, time or sequence")

    def test_previous_history_and_archive_bytes_are_preserved(self):
        previous, before = self.first_publication()
        candidate = self.publication(4, 2)
        after = self.run_assemble(candidate, self.deployed_baseline(previous), "next")
        old_history = json.loads((before / "history.json").read_bytes())
        new_history = json.loads((after / "history.json").read_bytes())
        self.assertEqual(new_history[:-1], old_history)
        for entry in old_history:
            old, new = (site / entry["path"] for site in (before, after))
            def inventory(archive):
                return {p.relative_to(archive): self.sha(p) for p in archive.rglob("*") if p.is_file()}
            self.assertEqual(inventory(old), inventory(new))

    def test_missing_history_or_changed_archive_checklist_is_rejected(self):
        previous = self.publication(3, 1)
        candidate = self.publication(4, 2)
        baseline, sums = self.deployed_baseline(previous)
        self.run_assemble(candidate | {"releases": candidate["releases"][1:]}, (baseline, sums),
                          "removed", error="Published release history was removed or changed")
        changed_sums = {name: value + b"\n" for name, value in sums.items()}
        self.run_assemble(candidate, (baseline, changed_sums),
                          "altered", error="Published archive files changed")
