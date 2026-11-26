"""A tiny in-memory stand-in for TAK Server's REST API, for TAK-mode tests.

Usage:
    fake = FakeTak()
    fake.route("GET", "/Marti/api/groups/all", lambda req: {"version": "3", "type": "...", "data": [...]})
    fake.install()          # every raven.tak.client.get_client() call now hits the fake
    ...
    fake.uninstall()

Or use the `fake_tak` fixture from tests/conftest.py-style local fixtures:
    @pytest.fixture
    def fake_tak():
        fake = FakeTak(); fake.install(); yield fake; fake.uninstall()

Handlers get the httpx.Request and return a dict/list (sent as JSON), a str/bytes body, an
httpx.Response, or a (status, body) tuple. Unrouted calls answer 404 and are recorded in
`fake.unrouted`. Every call is recorded in `fake.calls` as (method, path, request).
Path patterns may use {name} segments, e.g. "/Marti/api/missions/{name}".
"""

from __future__ import annotations

import json
import re

import httpx

from raven.tak import client as tak_client


class FakeTak:
    def __init__(self):
        self._routes: list[tuple[str, re.Pattern, object]] = []
        self.calls: list[tuple[str, str, httpx.Request]] = []
        self.unrouted: list[tuple[str, str]] = []

    def route(self, method: str, pattern: str, handler) -> "FakeTak":
        regex = "^" + re.sub(r"\\\{[^/]+?\\\}", r"[^/]+", re.escape(pattern)) + "$"
        self._routes.insert(0, (method.upper(), re.compile(regex), handler))
        return self

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append((request.method, path, request))
        for method, regex, handler in self._routes:
            if method == request.method and regex.match(path):
                result = handler(request) if callable(handler) else handler
                return _to_response(result)
        self.unrouted.append((request.method, path))
        return httpx.Response(404, text="not routed in FakeTak")

    def install(self) -> "FakeTak":
        tak_client.set_transport(httpx.MockTransport(self._handle))
        return self

    def uninstall(self) -> None:
        tak_client.set_transport(None)


def _to_response(result) -> httpx.Response:
    if isinstance(result, httpx.Response):
        return result
    status = 200
    if isinstance(result, tuple):
        status, result = result
    if result is None:
        return httpx.Response(status)
    if isinstance(result, (dict, list)):
        return httpx.Response(status, content=json.dumps(result), headers={"content-type": "application/json"})
    if isinstance(result, str):
        result = result.encode()
    return httpx.Response(status, content=result)


def envelope(data, type_="com.bbn.marti.remote.Data") -> dict:
    """TAK's usual JSON wrapper."""
    return {"version": "3", "type": type_, "data": data, "nodeId": "fake-node"}
