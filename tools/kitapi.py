"""Minimal LyftData HTTP API client for the kit runner (stdlib only)."""
import json
import os
import pathlib
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

ORIGIN = os.environ.get("LYFTDATA_URL", "http://lyftdata:3000").rstrip("/")
SECRETS = pathlib.Path("/kit/secrets")
SAST = timezone(timedelta(hours=2))


class ApiError(Exception):
    def __init__(self, method, route, status, body):
        super().__init__(f"{method} {route}: HTTP {status}: {body[:600]}")
        self.status, self.body = status, body

    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return {}


def now_sast():
    return datetime.now(SAST).isoformat(timespec="seconds")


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
