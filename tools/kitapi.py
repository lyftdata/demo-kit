"""Minimal LyftData HTTP API client for the kit runner (stdlib only)."""
import functools
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

ORIGIN = os.environ.get("LYFTDATA_URL", "http://lyftdata:3000").rstrip("/")
SECRETS = pathlib.Path("/kit/secrets")


class ApiError(Exception):
    def __init__(self, method, route, status, body):
        super().__init__(f"{method} {route}: HTTP {status}: {body[:600]}")
        self.status, self.body = status, body

    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return {}


@functools.cache
def kit_tz():
    """The kit's time zone: TZ, which compose.yaml sets from KIT_TZ (UTC by default). Resolved on first use, so
    importing this module never fails; kit.py calls it at start-up so a bad KIT_TZ stops every command early."""
    raw = os.environ.get("TZ") or "UTC"
    try:
        return ZoneInfo(raw.removeprefix(":"))
    except (ZoneInfoNotFoundError, ValueError):
        # Exit status 2, not 1: the kit script reads 1 from `licence --quiet` as "unlicensed".
        print(f"KIT_TZ={raw!r} is not an IANA time zone name (for example UTC or Europe/London). Fix it in .env.",
              file=sys.stderr)
        raise SystemExit(2) from None


def local_now():
    return datetime.now(kit_tz())


def now_iso():
    """Receipt timestamps: ISO 8601 in KIT_TZ, with its offset."""
    return local_now().isoformat(timespec="seconds")


def run_stamp():
    """Run ids and record-id prefixes: UTC, so they sort and never repeat across a daylight-saving change."""
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


class Api:
    def __init__(self):
        self.token = None

    def _raw(self, method, route, body=None, token=None, timeout=120):
        headers = {"Content-Type": "application/json", "x-lyftdata-tenant": "default"}
        if token:
            headers["Authorization"] = "Bearer " + token
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(ORIGIN + route, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode()
        except urllib.error.HTTPError as exc:
            raise ApiError(method, route.split("?")[0], exc.code, exc.read().decode(errors="replace")) from None
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return raw.strip()

    def login(self):
        password = (SECRETS / "admin-password").read_text().strip()
        result = self._raw("POST", "/api/tokens/create",
                           {"username": "admin", "password": password, "responseType": "text"})
        if isinstance(result, dict):
            result = result.get("access_token") or result.get("token")
        if not result:
            raise SystemExit("sign-in returned no token")
        self.token = result

    def call(self, method, route, body=None, timeout=120):
        if self.token is None:
            self.login()
        return self._raw(method, route, body, self.token, timeout)

    def get(self, route):
        return self.call("GET", route)

    def post(self, route, body=None):
        return self.call("POST", route, {} if body is None else body)


def wait_for(predicate, timeout, interval=2.0, what="condition"):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    raise SystemExit(f"timed out after {timeout}s waiting for {what}")
