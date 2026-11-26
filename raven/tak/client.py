"""The one HTTP client Raven uses to talk to TAK Server's REST API.

Mutual TLS: Raven presents an admin client certificate (RAVEN_TAK_ADMIN_CERT/KEY) and verifies
TAK's server certificate against TAK's CA (RAVEN_TAK_CA_CERT). Every adapter goes through
get_client() so tests can swap the transport (see tests/tak_fake.py).

Paths are given in full, e.g. "/Marti/api/groups/all" or "/user-management/api/list-users".
TAK wraps most Marti answers as {"version", "type", "data", "nodeId"}; use `data()` to unwrap.
"""

from __future__ import annotations

import ssl
import threading
from typing import Any

import httpx
from flask import current_app


class TakApiError(Exception):
    """TAK answered with an error, or could not be reached (status is None then)."""

    def __init__(self, message: str, status: int | None = None, body: str = ""):
        super().__init__(message)
        self.status = status
        self.body = body


class TakClient:
    def __init__(
        self,
        base_url: str,
        cert: str | None = None,
        key: str | None = None,
        ca: str | None = None,
        timeout: float = 20,
        transport: httpx.BaseTransport | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        if transport is not None:
            self._http = httpx.Client(base_url=self.base_url, transport=transport, timeout=timeout)
        else:
            context = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
            # TAK's server certificate is issued for its hostname/IP, not always 127.0.0.1
            context.check_hostname = False
            if cert:
                context.load_cert_chain(cert, key)
            self._http = httpx.Client(base_url=self.base_url, verify=context, timeout=timeout)

    def request(self, method: str, path: str, **kwargs) -> httpx.Response:
        try:
            response = self._http.request(method, path, **kwargs)
        except httpx.HTTPError as e:
            raise TakApiError(f"TAK Server unreachable: {e}") from e
        if response.status_code >= 400:
            raise TakApiError(
                f"TAK Server {method} {path} -> HTTP {response.status_code}",
                status=response.status_code,
                body=response.text[:2000],
            )
        return response

    def get(self, path: str, **kwargs) -> httpx.Response:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs) -> httpx.Response:
        return self.request("POST", path, **kwargs)

    def put(self, path: str, **kwargs) -> httpx.Response:
        return self.request("PUT", path, **kwargs)

    def delete(self, path: str, **kwargs) -> httpx.Response:
        return self.request("DELETE", path, **kwargs)

    def json(self, method: str, path: str, **kwargs) -> Any:
        response = self.request(method, path, **kwargs)
        if not response.content:
            return None
        try:
            return response.json()
        except ValueError as e:
            raise TakApiError(f"TAK Server {method} {path} returned non-JSON", response.status_code) from e

    def data(self, method: str, path: str, **kwargs) -> Any:
        """JSON answer with TAK's {"data": ...} envelope removed when present."""
        body = self.json(method, path, **kwargs)
        if isinstance(body, dict) and "data" in body and ("version" in body or "type" in body):
            return body["data"]
        return body

    def close(self):
        self._http.close()


_lock = threading.Lock()
_override_transport: httpx.BaseTransport | None = None
_clients: dict[tuple, TakClient] = {}


def set_transport(transport: httpx.BaseTransport | None) -> None:
    """Tests: route every TAK call through `transport` (None restores real TLS)."""
    global _override_transport
    with _lock:
        _override_transport = transport
        for client in _clients.values():
            client.close()
        _clients.clear()


def get_client(app=None) -> TakClient:
    app = app or current_app
    c = app.config
    key = (
        c.get("RAVEN_TAK_API_URL"),
        c.get("RAVEN_TAK_ADMIN_CERT"),
        c.get("RAVEN_TAK_ADMIN_KEY"),
        c.get("RAVEN_TAK_CA_CERT"),
        id(_override_transport),
    )
    with _lock:
        client = _clients.get(key)
        if client is None:
            client = TakClient(
                c.get("RAVEN_TAK_API_URL", "https://127.0.0.1:8443"),
                cert=c.get("RAVEN_TAK_ADMIN_CERT"),
                key=c.get("RAVEN_TAK_ADMIN_KEY"),
                ca=c.get("RAVEN_TAK_CA_CERT"),
                timeout=c.get("RAVEN_TAK_API_TIMEOUT", 20),
                transport=_override_transport,
            )
            _clients[key] = client
        return client
