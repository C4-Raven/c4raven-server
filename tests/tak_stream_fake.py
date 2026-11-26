"""Fakes for raven-tak-feed tests: throwaway certificates, an in-process TLS stand-in for TAK
Server's streaming port and an in-memory RabbitMQ boundary.

    certs = make_certs(tmp_path)            # ca.pem, server.pem/.key, client.pem/.key
    server = FakeTakStream(certs).start()   # 127.0.0.1:<random>, requires the client cert
    server.send(xml)                        # to every connected client
    server.wait_for(lambda: "..." in server.received_text())
    server.drop_clients()                   # simulate TAK closing the link
    server.stop()
"""

from __future__ import annotations

import datetime
import json
import socket
import ssl
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _write_key(key, path):
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )


def make_certs(folder):
    """A CA plus a server and a client certificate it signed. Returns a dict of paths."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca = (
        x509.CertificateBuilder()
        .subject_name(_name("fake-tak-ca"))
        .issuer_name(_name("fake-tak-ca"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    paths = {"ca": folder / "ca.pem"}
    paths["ca"].write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    for role, cn, usage in (
        ("server", "takserver", ExtendedKeyUsageOID.SERVER_AUTH),
        ("client", "raven-admin", ExtendedKeyUsageOID.CLIENT_AUTH),
    ):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = (
            x509.CertificateBuilder()
            .subject_name(_name(cn))
            .issuer_name(ca.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        paths[role] = folder / f"{role}.pem"
        paths[f"{role}_key"] = folder / f"{role}.key"
        paths[role].write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        _write_key(key, paths[f"{role}_key"])
    return paths


class FakeTakStream:
    """TAK's TLS streaming input: announces the protocol like TAK, answers t-x-c-t pings with
    TAK's t-x-c-t-r pong (unless pong=False) and records what clients send."""

    ANNOUNCE = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?><event version='2.0' uid='{uid}' "
        "type='t-x-takp-v' time='2026-01-01T00:00:00Z' start='2026-01-01T00:00:00Z' "
        "stale='2026-01-01T00:01:00Z' how='m-g'><point lat='0.0' lon='0.0' hae='0.0' ce='999999' "
        "le='999999'/><detail><TakControl><TakProtocolSupport version='1'/><TakServerVersionInfo "
        "serverVersion='5.8-RELEASE-69' apiVersion='3'/></TakControl></detail></event>"
    )
    PONG = (
        "<event version='2.0' uid='takPong' type='t-x-c-t-r' how='h-g-i-g-o' time='2026-01-01T00:00:00Z' "
        "start='2026-01-01T00:00:00Z' stale='2026-01-01T00:01:00Z'> <point ce='9999999' le='9999999' "
        "hae='0' lat='0' lon='0' /></event>"
    )

    def __init__(self, certs, pong=True):
        self.pong = pong
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(certs["server"]), str(certs["server_key"]))
        self.context.load_verify_locations(str(certs["ca"]))
        self.context.verify_mode = ssl.CERT_REQUIRED
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(5)
        self.port = self.listener.getsockname()[1]
        self.clients = []
        self.accepted = 0
        self.peer_cns = []
        self.received = bytearray()
        self.lock = threading.Lock()
        self.running = False

    def start(self):
        self.running = True
        threading.Thread(target=self._accept, daemon=True).start()
        return self

    def _accept(self):
        self.listener.settimeout(0.2)
        while self.running:
            try:
                raw, _ = self.listener.accept()
            except (socket.timeout, OSError):
                continue
            try:
                conn = self.context.wrap_socket(raw, server_side=True)
            except (ssl.SSLError, OSError):
                raw.close()
                continue
            cert = conn.getpeercert() or {}
            cn = dict(x[0] for x in cert.get("subject", ())).get("commonName")
            with self.lock:
                self.clients.append(conn)
                self.accepted += 1
                self.peer_cns.append(cn)
            conn.sendall(self.ANNOUNCE.format(uid=self.accepted).encode())
            threading.Thread(target=self._read, args=(conn,), daemon=True).start()

    def _read(self, conn):
        while self.running:
            try:
                data = conn.recv(65536)
            except OSError:
                break
            if not data:
                break
            with self.lock:
                self.received.extend(data)
            if self.pong and b"t-x-c-t" in data and b"t-x-c-t-r" not in data:
                try:
                    conn.sendall(self.PONG.encode())
                except OSError:
                    break
        with self.lock:
            if conn in self.clients:
                self.clients.remove(conn)

    def received_text(self):
        with self.lock:
            return self.received.decode("utf-8", errors="replace")

    def clear(self):
        with self.lock:
            self.received.clear()

    def send(self, xml):
        with self.lock:
            clients = list(self.clients)
        for conn in clients:
            conn.sendall(xml.encode() if isinstance(xml, str) else xml)

    def drop_clients(self):
        with self.lock:
            clients, self.clients = self.clients, []
        for conn in clients:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()

    def stop(self):
        self.running = False
        self.drop_clients()
        self.listener.close()

    @staticmethod
    def wait_for(condition, timeout=10.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if condition():
                return True
            time.sleep(0.02)
        return False


class FakeBroker:
    """The feed's RabbitMQ boundary, in memory."""

    def __init__(self):
        self.published = []
        self.bound = []
        self.lock = threading.Lock()

    def publish(self, exchange, routing_key, body, headers=None):
        with self.lock:
            self.published.append((exchange, routing_key, body, headers))

    def bind_dm(self, key):
        if key and key not in self.bound:
            self.bound.append(key)

    def messages(self, exchange):
        with self.lock:
            return [(rk, json.loads(body), headers) for ex, rk, body, headers in self.published if ex == exchange]
