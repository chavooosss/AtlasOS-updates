"""Read the previous operator-approved manifest at the successful Pages deployment."""
from email.utils import parsedate_to_datetime
from pathlib import PurePosixPath
import os
import re
import time
from urllib.error import HTTPError
import urllib.request

from enrollment import load_json

REPO = "chavooosss/AtlasOS-updates"
API = "https://api.github.com/repos/" + REPO
RAW = "https://raw.githubusercontent.com/" + REPO
SITE = "https://chavooosss.github.io/AtlasOS-updates"
COMMIT = re.compile(r"[0-9a-f]{40}")
DEPLOYMENTS_URL = API + "/deployments?environment=github-pages&per_page=20"
STATUS_URL = API + "/deployments/{deployment}/statuses?per_page=10"
STATUS_ENDPOINT = re.compile(re.escape(API) + r"/deployments/[1-9][0-9]*/statuses\?per_page=10")
API_ATTEMPTS = 3
API_WAIT_BUDGET = 180


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def numeric_header(value):
    value = (value or "").strip()
    if re.fullmatch(r"[0-9]+", value):
        # Very large hints exceed the bounded wait without requiring big integers.
        return int(value) if len(value) <= 12 else 10**12
    return None


def retry_delay(error, attempt):
    if error.code not in (403, 429):
        return None
    headers = error.headers
    raw_retry = headers.get("Retry-After")
    wait = numeric_header(raw_retry)
    now = time.time()
    if wait is None and raw_retry:
        try:
            retry_date = parsedate_to_datetime(raw_retry)
            if retry_date.tzinfo is not None:
                wait = retry_date.timestamp() - now
        except (ValueError, TypeError, OverflowError):
            pass

    remaining = numeric_header(headers.get("X-RateLimit-Remaining"))
    if remaining == 0:
        reset = numeric_header(headers.get("X-RateLimit-Reset"))
        if reset is None:
            # The primary limit is exhausted and its reset time is unknown.
            return None
        wait = max(wait or 0, reset - now + 1)
    if wait is not None:
        return max(1, wait)
    if error.code == 403 and b"rate limit" not in error.read(8192).lower():
        # Permission errors take the failure path immediately.
        return None
    return 60 * (2**attempt)


def read_url(url):
    is_api = url == DEPLOYMENTS_URL or STATUS_ENDPOINT.fullmatch(url) is not None
    opener = urllib.request.build_opener(NoRedirect())
    req = urllib.request.Request(url, headers={
        "User-Agent": "AtlasOS-Pages-verify", "Cache-Control": "no-cache",
    })
    if is_api:
        req.add_header("Accept", "application/vnd.github+json")
        token = os.environ.get("GITHUB_TOKEN")
        if token:
            if not re.fullmatch(r"[\x21-\x7e]+", token):
                raise ValueError("Invalid GitHub deployments API token format")
            req.add_unredirected_header("Authorization", f"Bearer {token}")

    wait_budget = API_WAIT_BUDGET
    for attempt in range(API_ATTEMPTS):
        try:
            with opener.open(req, timeout=15) as response:
                data = response.read(1024 * 1024 + 1)
        except HTTPError as error:
            if not is_api:
                raise
            with error:
                delay = retry_delay(error, attempt)
            if delay is None:
                raise ValueError(f"GitHub deployments API HTTP {error.code}") from None
            if attempt + 1 == API_ATTEMPTS or delay > wait_budget:
                raise ValueError(f"GitHub deployments API rate limit (HTTP {error.code}); "
                                 "bounded retry unavailable or exhausted") from None
            wait_budget -= delay
            time.sleep(delay)
            continue
        if len(data) > 1024 * 1024:
            raise ValueError("Invalid deployed baseline size")
        return data


def load():
    # Use GitHub's deployment record, not a mutable or cached Pages index.
    records = load_json(read_url(DEPLOYMENTS_URL))
    for item in records:
        deployment = item["id"]
        if type(deployment) is not int or deployment < 1 or item["environment"] != "github-pages":
            raise ValueError("Invalid deployment record")
        statuses = load_json(read_url(STATUS_URL.format(deployment=deployment)))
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

