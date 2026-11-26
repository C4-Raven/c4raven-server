"""raven-tak-helper against a fake TAK_HOME whose makeCert.sh/revokeCert.sh are small stubs, and
raven.tak.helper_client against the helper's real unix socket server."""

import base64
import json
import os
import socket
import stat
import subprocess
import threading

import pytest

from raven.tak import helper_client
from raven.tak.client import TakApiError
from raven.tak.helper import raven_tak_helper as helper_mod

MAKE_CERT = """#!/bin/bash
# stub of TAK's makeCert.sh: makeCert.sh client <name>
set -e
[ "$1" = "client" ] || exit 2
[ -n "$STATE" ] && [ -n "$CITY" ] && [ -n "$ORGANIZATIONAL_UNIT" ] || { echo "metadata missing" >&2; exit 3; }
echo "$PASS" > files/.last-pass
cd files
openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=$2" -keyout "$2.key" -out "$2.pem" -days 2 2>/dev/null
printf 'P12-%s' "$2" > "$2.p12"
"""

REVOKE_CERT = """#!/bin/bash
# stub of TAK's revokeCert.sh <cert> <ca key> <ca cert>
set -e
serial=$(openssl x509 -noout -serial -in "$1.pem" | cut -d= -f2)
printf 'R\\t300101000000Z\\t250101000000Z\\t%s\\tunknown\\t/CN=x\\n' "$serial" >> files/crl_index.txt
echo "$1 $2 $3" > files/.last-revoke
"""


def _write(path, text, mode=0o644):
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


@pytest.fixture
def tak_home(tmp_path):
    home = tmp_path / "tak"
    files = home / "certs" / "files"
    files.mkdir(parents=True)
    _write(home / "certs" / "makeCert.sh", MAKE_CERT, 0o755)
    _write(home / "certs" / "revokeCert.sh", REVOKE_CERT, 0o755)
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
         "-subj", "/C=US/ST=Virginia/L=Arlington/O=Org/OU=Unit/CN=TAK CA",
         "-keyout", str(files / "ca-do-not-share.key"), "-out", str(files / "ca.pem")],
        check=True, capture_output=True,
    )  # fmt: skip
    (files / "truststore-root.p12").write_bytes(b"TRUSTSTORE")
    _write(home / "version.txt", "5.8-RELEASE-69\n")
    return home


@pytest.fixture
def helper(tak_home, tmp_path):
    return helper_mod.Helper(str(tak_home), str(tmp_path / "state"), ca_pass="capass", cert_pass="certpass")


def _call(helper, **request):
    return helper.handle_line(json.dumps(request))


def test_name_validation():
    for bad in ("", "a b", "../x", "x;rm", "a" * 65, ".hidden", "ca", "takserver", "truststore-root",
                "ca-do-not-share", "bob-trusted", "raven-admin", 5, None):  # fmt: skip
        with pytest.raises(helper_mod.HelperError):
            helper_mod.validate_name(bad)
    assert helper_mod.validate_name("Alpha-1.unit_2") == "Alpha-1.unit_2"


def test_request_parsing_is_strict(helper):
    assert _call(helper, op="shell", name="x") == {"ok": False, "error": "unknown op"}
    assert not _call(helper, op="make_client")["ok"]
    reply = _call(helper, op="make_client", name="bob", extra="1")
    assert not reply["ok"] and "unexpected" in reply["error"]
    assert helper.handle_line("not json")["ok"] is False
    assert helper.handle_line("[1]")["ok"] is False


def test_make_client_runs_makecert_with_ca_subject(helper, tak_home):
    reply = _call(helper, op="make_client", name="bob")
    assert reply["ok"], reply
    assert reply["name"] == "bob" and reply["existing"] is False
    assert base64.b64decode(reply["p12_b64"]) == b"P12-bob"
    assert "BEGIN CERTIFICATE" in reply["pem"]
    assert reply["password"] == "certpass"
    assert (tak_home / "certs" / "files" / ".last-pass").read_text().strip() == "certpass"
    # handed out again, not remade
    again = _call(helper, op="make_client", name="bob")
    assert again["ok"] and again["existing"] is True and again["pem"] == reply["pem"]


def test_make_client_never_touches_foreign_certs(helper, tak_home):
    (tak_home / "certs" / "files" / "admin.pem").write_text("x")
    reply = _call(helper, op="make_client", name="admin")
    assert not reply["ok"] and "not issued by Raven" in reply["error"]
    assert (tak_home / "certs" / "files" / "admin.pem").read_text() == "x"


def test_revoke_then_make_again_archives(helper, tak_home):
    first = _call(helper, op="make_client", name="carol")
    revoked = _call(helper, op="revoke", name="carol")
    assert revoked["ok"], revoked
    files = tak_home / "certs" / "files"
    args = (files / ".last-revoke").read_text().split()
    assert args == [str(files / "carol"), str(files / "ca-do-not-share"), str(files / "ca")]
    assert not _call(helper, op="revoke", name="carol")["ok"]  # already revoked
    second = _call(helper, op="make_client", name="carol")
    assert second["ok"] and second["existing"] is False and second["pem"] != first["pem"]
    assert any(p.name.startswith("carol-") for p in (files / "raven-archive").iterdir())


def test_revoke_unknown(helper):
    reply = _call(helper, op="revoke", name="nobody")
    assert not reply["ok"] and "no certificate" in reply["error"]


def test_failing_script_reports_error(helper, tak_home):
    _write(tak_home / "certs" / "makeCert.sh", "#!/bin/bash\necho boom >&2\nexit 7\n", 0o755)
    reply = _call(helper, op="make_client", name="dave")
    assert not reply["ok"] and "exit 7" in reply["error"] and "boom" in reply["error"]


def test_truststore_and_version(helper):
    trust = _call(helper, op="truststore")
    assert trust["ok"] and base64.b64decode(trust["p12_b64"]) == b"TRUSTSTORE"
    assert _call(helper, op="version") == {"ok": True, "version": "5.8-RELEASE-69"}


@pytest.fixture
def served(helper, tmp_path):
    path = str(tmp_path / "helper.sock")
    server = helper_mod.HelperServer(helper, path=path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield path
    server.shutdown()
    server.server_close()


def test_socket_permissions(served):
    assert stat.S_IMODE(os.stat(served).st_mode) == 0o660


def test_helper_client_round_trip(app, served):
    app.config["RAVEN_TAK_HELPER_SOCKET"] = served
    with app.app_context():
        assert helper_client.available()
        assert helper_client.call("version") == {"version": "5.8-RELEASE-69"}
        made = helper_client.call("make_client", name="erin")
        assert made["name"] == "erin" and "ok" not in made
        with pytest.raises(TakApiError, match="invalid name"):
            helper_client.call("make_client", name="bad name")


def test_helper_client_not_running(app, tmp_path):
    app.config["RAVEN_TAK_HELPER_SOCKET"] = str(tmp_path / "missing.sock")
    with app.app_context():
        assert not helper_client.available()
        with pytest.raises(TakApiError, match="not running"):
            helper_client.call("version")


def test_oversized_request_refused(served):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(served)
    sock.sendall(b'{"op":"version","x":"' + b"a" * 5000 + b'"}\n')
    reply = json.loads(sock.makefile().readline())
    sock.close()
    assert reply == {"ok": False, "error": "request too long"}
