"""Validate pre-signed Testing enrollment and stage only approved public bytes."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

KEYS = {
    "archive": ("B68EDCD7361C870BD6497A3C7EBD9EA0DC77338A", "30e8e08ae02ccc993d156389963e1b51a207a62cceb8cb6760f385529b652777"),
    "device": ("E68587264D908E319637B7B61B85BEE9F3E31DC9", "996d910d44ea1ee08b258e232b0e15705eed1dcf8a04135ae314c2e891d78037"),
    "policy": ("CEA7DBC3FFE9FD8D77CD8C3AE2A6C7E42235008C", "ed45889bcf385db6993830d46e0f119d32c2f3fe52fe892d080c41858e4ab32d"),
}
HEX = re.compile(r"[a-f0-9]{64}")
SCOPE = re.compile(r"[a-z0-9-]{1,64}")
PACKAGES = {"atlasos-shell", "atlasos-materials", "atlasos-updater"}
CONTROLS = {"preinst", "postinst", "prerm", "postrm", "triggers", "conffiles"}
VERSION = re.compile(r"0\.6\.5\+atlasos\.[1-9][0-9]*(?:-[1-9][0-9]*)?")
LIMIT = 128 * 1024
FIRST_SERIAL = 3
COMMON = set("schema channel issued expires sequence".split())


def fields(value, expected):
    if not isinstance(value, dict) or set(value) != expected:
        raise ValueError("Unexpected enrollment schema")


def load_json(data):
    def mapping(pairs):
        result = {}
        for name, value in pairs:
            if name in result:
                raise ValueError("Duplicate JSON field")
            result[name] = value
        return result

    def invalid(_value):
        raise ValueError("Invalid JSON number")

    return json.loads(data, object_pairs_hook=mapping, parse_constant=invalid)


def positive(value):
    return type(value) is int and 0 < value < (1 << 53)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hex_digest(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def checked(path, sha256):
    if not hex_digest(sha256) or path.stat().st_size > LIMIT:
        raise ValueError("Invalid enrollment size or digest")
    data = path.read_bytes()
    if digest(data) != sha256:
        raise ValueError("Enrollment bytes differ from operator approval")
    return data


def status(command):
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
    if result.returncode:
        raise ValueError("Production OpenPGP verification failed")
    return result.stdout.decode("ascii", errors="replace")


def keyrings(root, config, input_path):
    fields(config, {"device", "policy"})
    keys = {}
    with tempfile.TemporaryDirectory(prefix="atlas-keycheck-") as home:
        for role, row in config.items():
            fields(row, {"path", "sha256"})
            fingerprint, pinned = KEYS[role]
            path = input_path(root, row["path"])
            if row["sha256"] != pinned:
                raise ValueError("Unapproved production enrollment keyring")
            checked(path, pinned)
            listing = status(["gpg", "--batch", "--no-options", "--homedir", home,
                              "--with-colons", "--show-keys", str(path)])
            records = [row.split(":") for row in listing.splitlines()]
            primary = [i for i, record in enumerate(records) if record[0] == "pub"]
            if (len(primary) != 1 or any(r[0] in {"sec", "ssb"} for r in records)
                    or records[primary[0] + 1][0] != "fpr"
                    or records[primary[0] + 1][9] != fingerprint):
                raise ValueError("Unexpected production public key")
            keys[role] = path
    return keys


def verify_signature(payload, signature, key, fingerprint):
    with tempfile.TemporaryDirectory(prefix="atlas-doc-") as home:
        text = status(["gpg", "--batch", "--no-options", "--homedir", home, "--no-default-keyring",
                       "--keyring", str(key), "--status-fd", "1", "--verify", str(signature), str(payload)])
    events = [line.split()[1:] for line in text.splitlines() if line.startswith("[GNUPG:] ")]
    signatures = [row for row in events if row[0] == "VALIDSIG"]
    bad = {"EXPSIG", "EXPKEYSIG", "REVKEYSIG", "KEYEXPIRED", "SIGEXPIRED", "KEYREVOKED"}
    if len(signatures) != 1 or signatures[0][-1] != fingerprint or any(row[0] in bad for row in events):
        raise ValueError("Unexpected enrollment signature authority or invalid signature")


def document(root, row, key, role, expected, input_path):
    payload = input_path(root, row["path"])
    signature = input_path(root, row["path"] + ".sig")
    raw = checked(payload, row["sha256"])
    sig = checked(signature, row["signature_sha256"])
    with tempfile.TemporaryDirectory(prefix="atlas-signed-") as temp:
        file = Path(temp) / "document"
        file.write_bytes(raw)
        signed = file.with_suffix(".sig")
        signed.write_bytes(sig)
        verify_signature(file, signed, key, KEYS[role][0])
    value = load_json(raw)
    fields(value, COMMON | expected)
    if (type(value["schema"]) is not int or value["schema"] != 1 or value["channel"] != "testing"
            or not all(positive(value[name]) for name in ("issued", "expires", "sequence"))
            or not value["issued"] <= int(time.time()) < value["expires"]
            or value["expires"] - value["issued"] > 7 * 86400
            or value["sequence"] != row["sequence"]):
        raise ValueError("Bad enrollment channel, time or sequence")
    return value, (raw, sig)


def row_schema(row, extra=()):
    fields(row, {"path", "sha256", "signature_sha256", "sequence"} | set(extra))
    if (not positive(row["sequence"]) or not hex_digest(row["sha256"])
            or not hex_digest(row["signature_sha256"]) or not isinstance(row["path"], str)):
        raise ValueError("Invalid operator enrollment approval")


def approve_forward(candidate, previous):
    """Compare operator pins to the last successfully deployed manifest."""
    if previous is None:
        if any(row["sequence"] != 1 for row in
               (candidate["catalog"], candidate["policy"], *candidate["devices"].values())):
            raise ValueError("Initial enrollment sequences must be one")
        if any(row["status"] != "active" for row in candidate["devices"].values()):
            raise ValueError("First enrollment requires active device grants")
        return
    if candidate["serial"] < previous["serial"] or (candidate["serial"] == previous["serial"]
            and candidate["release_sha256"] != previous["release_sha256"]):
        raise ValueError("Enrollment release replay")
    if not previous["devices"].keys() <= candidate["devices"].keys():
        raise ValueError("Previously published grants must remain present")
    pairs = [(previous[name], candidate[name]) for name in ("catalog", "policy")]
    pairs.extend((old, candidate["devices"][identity]) for identity, old in previous["devices"].items())
    for old, new in pairs:
        if (new["sequence"] < old["sequence"] or
                (new["sequence"] == old["sequence"] and new["sha256"] != old["sha256"])):
            raise ValueError("Enrollment sequence replay")
    for identity, new in candidate["devices"].items():
        old = previous["devices"].get(identity)
        if old is None and (new["sequence"] != 1 or new["status"] != "active"):
            raise ValueError("New device requires an active initial sequence")
        if old is not None and (new["minimum_serial"] < old["minimum_serial"]
                                or new["scope"] != old["scope"]):
            raise ValueError("Device authorization regression")


def validate_policy(policy, targets, installed):
    if not isinstance(policy["packages"], dict) or set(policy["packages"]) != PACKAGES:
        raise ValueError("Unexpected policy package names")
    fields(installed, PACKAGES)
    for name, row in policy["packages"].items():
        fields(row, set("installed target architecture size sha256".split()))
        expected = targets[name]
        if (not positive(row["size"]) or not isinstance(row["installed"], str)
                or not VERSION.fullmatch(row["installed"]) or row["installed"] != installed[name]
                or any(row[key] != expected[key] for key in expected)
                or subprocess.run(["dpkg", "--compare-versions", row["target"], "gt", row["installed"]]).returncode):
            raise ValueError("Policy package differs from approved transition")
    controls = policy["installed_controls"]
    if not isinstance(controls, dict) or not controls:
        raise ValueError("Missing policy maintenance pins")
    for name, sha in controls.items():
        package, _, control = name.partition(".")
        if package not in PACKAGES or control not in CONTROLS or not hex_digest(sha):
            raise ValueError("Invalid maintenance pin")


def prepare(root, config, previous, head, targets, archive_until, input_path):
    fields(config, {"keyrings", "serial", "release_sha256", "installed", "catalog", "policy", "devices"})
    if (not positive(config["serial"]) or config["serial"] < FIRST_SERIAL
            or (config["serial"], config["release_sha256"]) != head):
        raise ValueError("Enrollment is not linked to the Testing archive head")
    if not isinstance(config["devices"], dict) or not 1 <= len(config["devices"]) <= 256:
        raise ValueError("Expected an approved device inventory")
    for name in ("catalog", "policy"):
        row_schema(config[name])
    for identity, row in config["devices"].items():
        row_schema(row, ("status", "scope", "minimum_serial"))
        if (not hex_digest(identity) or row["status"] not in ("active", "revoked")
                or not isinstance(row["scope"], str) or not SCOPE.fullmatch(row["scope"])
                or not positive(row["minimum_serial"])):
            raise ValueError("Invalid approved device record")
    approve_forward(config, previous)
    keys = keyrings(root, config["keyrings"], input_path)
    prefix = "signed/enrollment/testing"
    for name, path in (("catalog", "current.json"), ("policy", f"policies/{config['policy']['sha256']}.json")):
        if config[name]["path"] != f"{prefix}/{path}":
            raise ValueError("Unexpected enrollment input path")
    catalog, catalog_bytes = document(root, config["catalog"], keys["policy"], "policy",
                                     {"serial", "release_sha256", "policy_sha256"}, input_path)
    policy, policy_bytes = document(root, config["policy"], keys["policy"], "policy",
                                   {"serial", "release_sha256", "scope", "packages", "installed_controls"}, input_path)
    for value in (catalog, policy):
        if (not positive(value["serial"]) or (value["serial"], value["release_sha256"]) != head
                or value["expires"] > archive_until):
            raise ValueError("Invalid policy archive link or validity")
    if (catalog["policy_sha256"] != config["policy"]["sha256"]
            or catalog["expires"] > policy["expires"]
            or not isinstance(policy["scope"], str) or not SCOPE.fullmatch(policy["scope"])):
        raise ValueError("Invalid catalog policy link")
    validate_policy(policy, targets, config["installed"])
    output = {"current.json": catalog_bytes,
              f"policies/{config['policy']['sha256']}.json": policy_bytes}
    for identity, row in config["devices"].items():
        name = f"devices/{identity}.json"
        if row["path"] != f"{prefix}/{name}":
            raise ValueError("Unexpected approved device input path")
        grant, data = document(root, row, keys["device"], "device",
                               {"device", "status", "scope", "minimum_serial"}, input_path)
        if (grant["device"] != identity or not positive(grant["minimum_serial"])
                or any(grant[k] != row[k] for k in ("status", "scope", "minimum_serial"))
                or (grant["status"] == "active" and
                    (grant["scope"] != policy["scope"] or grant["minimum_serial"] > head[0]))):
            raise ValueError("Device file does not match approval or current policy")
        output[name] = data
    return output

