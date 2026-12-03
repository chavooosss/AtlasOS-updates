"""Read the previous operator-approved manifest at the successful Pages deployment."""
from pathlib import PurePosixPath
import re
import urllib.request

from enrollment import load_json

REPO = "chavooosss/AtlasOS-updates"
API = "https://api.github.com/repos/" + REPO
RAW = "https://raw.githubusercontent.com/" + REPO
SITE = "https://chavooosss.github.io/AtlasOS-updates"
COMMIT = re.compile(r"[0-9a-f]{40}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_url(url):
    opener = urllib.request.build_opener(NoRedirect())
    req = urllib.request.Request(url, headers={
        "User-Agent": "AtlasOS-Pages-verify", "Cache-Control": "no-cache",
    })
    with opener.open(req, timeout=15) as response:
        data = response.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise ValueError("Invalid deployed baseline size")
        return data


def load():
    # Use GitHub's deployment record, not a mutable or cached Pages index.
    records = load_json(read_url(API + "/deployments?environment=github-pages&per_page=20"))
    for item in records:
        deployment = item["id"]
        if type(deployment) is not int or deployment < 1 or item["environment"] != "github-pages":
            raise ValueError("Invalid deployment record")
        statuses = load_json(read_url(f"{API}/deployments/{deployment}/statuses?per_page=10"))
        if not statuses:
            raise ValueError("Latest Pages deployment state is undetermined")
        status = statuses[0]
        if status["state"] in {"error", "failure", "inactive"}:
            continue
        if (status["state"] != "success" or status["environment_url"].rstrip("/") != SITE
                or not COMMIT.fullmatch(item["sha"])):
            raise ValueError("Pages baseline unavailable or deployment in progress")
        base = f"{RAW}/{item['sha']}"
        manifest = load_json(read_url(base + "/publication.json"))
        sums = {}
        for release in manifest["releases"]:
            archive = release["archive"]
            path = PurePosixPath(archive)
            if (path.is_absolute() or path.as_posix() != archive or not re.fullmatch(
                    r"signed/(?:testing|stable)-[1-9][0-9]*", archive)):
                raise ValueError("Invalid historical archive path")
            sums[archive] = read_url(base + f"/{archive}/SHA256SUMS")
        print(f"Previous successful Pages deployment: {item['sha']}")
        return manifest, sums
    raise ValueError("Previous successful Pages deployment could not be verified")

