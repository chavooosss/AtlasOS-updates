import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import deployed
import enrollment
import pages

ID = "d" * 64
RELEASE = "a" * 64
PACKAGES = sorted(enrollment.PACKAGES)


class EnrollmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gpg = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.gpg.cleanup)
        cls.command = ["gpg", "--batch", "--no-options", "--homedir", cls.gpg.name]
        cls.authorities = {}
        cls.public = {}
        for role in ("device", "policy"):
            uid = f"AtlasOS QA {role} <{role}@example.invalid>"
            subprocess.run([*cls.command, "--pinentry-mode", "loopback", "--passphrase", "",
                            "--quick-generate-key", uid, "ed25519", "sign", "0"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)
            raw = subprocess.check_output([*cls.command, "--with-colons", "--list-keys", uid], stderr=subprocess.PIPE)
            fp = next(line.split(b":")[9].decode() for line in raw.splitlines() if line.startswith(b"fpr:"))
            key = subprocess.check_output([*cls.command, "--export", fp])
            cls.authorities[role] = (fp, enrollment.digest(key))
            cls.public[role] = key

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        guard = patch.dict(enrollment.KEYS, self.authorities)
        guard.start()
        self.addCleanup(guard.stop)
        self.now = int(time.time())
        self.common = {"schema": 1, "channel": "testing", "issued": self.now - 1,
                       "expires": self.now + 300, "sequence": 1}
        self.targets = {name: {"target": "0.6.5+atlasos.50", "architecture": "all",
                               "size": 328, "sha256": "b" * 64} for name in PACKAGES}
        self.device = self.common | {"device": ID, "status": "active", "scope": "lenovo-pilot",
                                     "minimum_serial": 3}
        self.policy = self.common | {"serial": 3, "release_sha256": RELEASE, "scope": "lenovo-pilot",
                      "packages": {name: row | {"installed": "0.6.5+atlasos.49"} for name, row in self.targets.items()},
                      "installed_controls": {"atlasos-shell.postinst": "c" * 64}}

    def sign(self, path, payload, role):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(json.dumps(payload) + "\n")
        signature = file.with_suffix(".json.sig")
        subprocess.run([*self.command, "--yes", "--local-user", enrollment.KEYS[role][0],
                        "--output", str(signature), "--detach-sign", str(file)],
                       check=True, stderr=subprocess.PIPE)
        return {"path": path, "sha256": enrollment.digest(file.read_bytes()),
                "signature_sha256": enrollment.digest(signature.read_bytes()), "sequence": payload["sequence"]}

    def fixture(self, *, wrong_authority=False, catalog_overrides=None):
        base = "signed/enrollment/testing"
        policy = self.sign(f"{base}/policies/tmp.json", self.policy, "policy")
        old = self.root / policy["path"]
        policy["path"] = f"{base}/policies/{policy['sha256']}.json"
        new = self.root / policy["path"]
        old.rename(new)
        old.with_suffix(".json.sig").rename(new.with_suffix(".json.sig"))
        catalog = self.sign(f"{base}/current.json", self.common | {"serial": 3, "release_sha256": RELEASE,
                            "policy_sha256": policy["sha256"]} | (catalog_overrides or {}), "policy")
        grant = self.sign(f"{base}/devices/{ID}.json", self.device, "policy" if wrong_authority else "device")
        grant.update({k: self.device[k] for k in ("status", "scope", "minimum_serial")})
        rings = {}
        for role, key in self.public.items():
            path = f"{role}.gpg"
            (self.root / path).write_bytes(key)
            rings[role] = {"path": path, "sha256": enrollment.KEYS[role][1]}
        return {"keyrings": rings, "serial": 3, "release_sha256": RELEASE,
                "installed": {name: "0.6.5+atlasos.49" for name in PACKAGES},
                "catalog": catalog, "policy": policy, "devices": {ID: grant}}

    def prepare(self, config, previous=None):
        return enrollment.prepare(self.root, config, previous, (3, RELEASE), self.targets, self.now + 600,
                                  pages.input_path)

    def test_valid_exact_paths_and_allowlist(self):
        config = self.fixture()
        (self.root / "signed/enrollment/testing/unrelated.txt").write_text("fixture")
        output = self.prepare(config)
        self.assertEqual(set(output), {"current.json", f"devices/{ID}.json",
                                      f"policies/{config['policy']['sha256']}.json"})
        for path, (payload, signature) in output.items():
            leaf = self.root / "signed/enrollment/testing" / path
            self.assertEqual(payload, leaf.read_bytes())
            self.assertEqual(signature, leaf.with_suffix(".json.sig").read_bytes())

    def test_missing_device_signature(self):
        config = self.fixture()
        (self.root / config["devices"][ID]["path"]).with_suffix(".json.sig").unlink()
        with self.assertRaises(FileNotFoundError):
            self.prepare(config)

    def test_missing_policy(self):
        config = self.fixture()
        (self.root / config["policy"]["path"]).unlink()
        with self.assertRaises(FileNotFoundError):
            self.prepare(config)

    def test_wrong_signer(self):
        with self.assertRaisesRegex(ValueError, "OpenPGP"):
            self.prepare(self.fixture(wrong_authority=True))

    def test_changed_payload_even_if_approval_recomputed(self):
        config = self.fixture()
        path = self.root / config["catalog"]["path"]
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "operator approval"):
            self.prepare(config)
        config["catalog"]["sha256"] = enrollment.digest(path.read_bytes())
        with self.assertRaisesRegex(ValueError, "OpenPGP"):
            self.prepare(config)

    def test_expired_signed_grant(self):
        self.device.update(issued=self.now - 120, expires=self.now - 1)
        with self.assertRaisesRegex(ValueError, "time"):
            self.prepare(self.fixture())

    def test_bad_release(self):
        self.policy["release_sha256"] = "e" * 64
        with self.assertRaisesRegex(ValueError, "archive link"):
            self.prepare(self.fixture())

    def test_bad_series(self):
        with self.assertRaisesRegex(ValueError, "archive link"):
            self.prepare(self.fixture(catalog_overrides={"serial": 2}))

    def test_bad_channel(self):
        self.device["channel"] = "stable"
        with self.assertRaisesRegex(ValueError, "channel"):
            self.prepare(self.fixture())

    def test_unapproved_version(self):
        self.policy["packages"][PACKAGES[0]]["target"] = "0.6.5+atlasos.51"
        with self.assertRaisesRegex(ValueError, "transition"):
            self.prepare(self.fixture())

    def test_replay_same_sequence_different_bytes_or_removed_device(self):
        current = self.fixture()
        previous = copy.deepcopy(current)
        previous["devices"][ID]["sha256"] = "9" * 64
        with self.assertRaisesRegex(ValueError, "replay"):
            self.prepare(current, previous)
        previous = copy.deepcopy(current)
        previous["devices"]["e" * 64] = previous["devices"][ID]
        with self.assertRaisesRegex(ValueError, "remain"):
            self.prepare(current, previous)

    def test_old_device_sequence_and_new_revocation(self):
        old = self.fixture()
        self.device.update(sequence=2, status="revoked")
        new = self.fixture()
        self.prepare(new, old)
        with self.assertRaisesRegex(ValueError, "replay"):
            self.prepare(old, new)

    def test_new_device_cannot_skip_initial_sequence(self):
        self.device["sequence"] = 2
        with self.assertRaisesRegex(ValueError, "must be one"):
            self.prepare(self.fixture())

    def test_duplicate_json_fields(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            enrollment.load_json(b'{"channel":"testing","channel":"stable"}')


class WorkflowTests(unittest.TestCase):
    def test_baseline_uses_successful_deployment_commit(self):
        sha = "a" * 40
        records = [{"id": 987, "environment": "github-pages", "sha": sha}]
        statuses = [{"state": "success", "environment_url": deployed.SITE + "/"}]
        manifest = {"releases": [{"archive": "signed/testing-2"}]}
        data = [json.dumps(v).encode() for v in (records, statuses, manifest)] + [b"pinned sums"]
        with patch.object(deployed, "read_url", side_effect=data) as read:
            self.assertEqual(deployed.load(), (manifest, {"signed/testing-2": b"pinned sums"}))
        self.assertIn(sha + "/publication.json", read.call_args_list[2].args[0])

    def test_in_progress_baseline_fails_closed(self):
        records = [{"id": 987, "environment": "github-pages", "sha": "a" * 40}]
        with patch.object(deployed, "read_url",
                          side_effect=[json.dumps(records), '[{"state":"in_progress"}]']):
            with self.assertRaisesRegex(ValueError, "in progress"):
                deployed.load()


if __name__ == "__main__":
    unittest.main()

