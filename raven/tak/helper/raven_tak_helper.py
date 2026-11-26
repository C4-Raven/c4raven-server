#!/usr/bin/env python3
"""raven-tak-helper: runs TAK Server's own certificate scripts for Raven.

Runs as user tak (systemd, system python3, standard library only) and listens on a unix socket
that only the raven group can open. raven.service can't do this itself: it has NoNewPrivileges and
TAK's CA key belongs to tak.

Protocol: one JSON object per line, one JSON reply line. Ops, and nothing else:
  {"op": "make_client", "name": "<cn>"} -> makeCert.sh client <cn> in $TAK_HOME/certs
      {"ok": true, "name", "p12_b64", "pem", "password", "existing": bool}
  {"op": "revoke", "name": "<cn>"}      -> revokeCert.sh for files/<cn>.pem   {"ok": true, "serial"}
  {"op": "truststore"}                  -> files/truststore-root.p12          {"ok": true, "p12_b64", "password"}
  {"op": "version"}                     -> TAK Server version                  {"ok": true, "version"}
Errors: {"ok": false, "error": "..."}.

makeCert.sh reads cert-metadata.sh, which needs STATE, CITY and ORGANIZATIONAL_UNIT unless the
admin wrote them into the file; the helper passes the values of TAK's own CA certificate (or
STATE/CITY/ORGANIZATION/ORGANIZATIONAL_UNIT from its environment). CAPASS is the CA key password
and PASS the password of the new key and .p12 (both default atakatak, like TAK's scripts):
RAVEN_TAK_CA_PASS and RAVEN_TAK_CERT_PASS. The new files land in $TAK_HOME/certs/files/<cn>.*.

A name whose files already exist is only handed out again if this helper issued it (state file
in RAVEN_TAK_HELPER_STATE): a TAK admin's own certificates, the server's keystore and the CA
are never read or overwritten. If a cert the helper issued has been revoked, its files move to
files/raven-archive/ and a new one is made.
"""

import argparse
import base64
import datetime
import grp
import json
import os
import re
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import zipfile

NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
MAX_REQUEST = 4096
SCRIPT_TIMEOUT = 180
OPS = {"make_client": ("name",), "revoke": ("name",), "truststore": (), "version": ()}

# TAK's own files in certs/files: never a client certificate name
RESERVED_NAMES = {"ca", "ca-do-not-share", "ca-trusted", "takserver", "martiuser", "raven-admin", "crl_index"}
RESERVED_PREFIXES = ("truststore", "fed-truststore", "ca-", "config-")
# Intermediate files makeCert.sh / revokeCert.sh write next to a cert
RESERVED_SUFFIXES = ("-trusted", "-temp", "-revoke", "-signing", "-signing-temp")
CERT_EXTENSIONS = (".pem", ".key", ".p12", ".jks", ".csr")

SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_SUBJECT_ENV = {
    "stateOrProvinceName": "STATE",
    "localityName": "CITY",
    "organizationName": "ORGANIZATION",
    "organizationalUnitName": "ORGANIZATIONAL_UNIT",
}


class HelperError(Exception):
    pass


def log(message):
    print(message, file=sys.stderr, flush=True)


def validate_name(name):
    if not isinstance(name, str) or not NAME_RE.match(name) or name.startswith("."):
        raise HelperError("invalid name: use 1-64 letters, digits, dots, dashes or underscores")
    lowered = name.lower()
    if (
        lowered in RESERVED_NAMES
        or lowered.startswith(RESERVED_PREFIXES)
        or lowered.endswith(RESERVED_SUFFIXES)
    ):
        raise HelperError(f"{name} is reserved for TAK Server's own certificates")
    return name


def parse_request(line):
    """The (op, args) of one request line, or HelperError."""
    try:
        request = json.loads(line)
    except ValueError:
        raise HelperError("request is not JSON")
    if not isinstance(request, dict):
        raise HelperError("request must be a JSON object")
    op = request.get("op")
    if op not in OPS:
        raise HelperError("unknown op")
    allowed = set(OPS[op]) | {"op"}
    extra = set(request) - allowed
    if extra:
        raise HelperError("unexpected field(s): " + ", ".join(sorted(str(k) for k in extra)))
    args = {}
    for key in OPS[op]:
        if key not in request:
            raise HelperError(f"missing {key}")
        args[key] = validate_name(request[key])
    return op, args


class Helper:
    def __init__(self, tak_home, state_dir, ca_pass="atakatak", cert_pass=None, env=None):
        self.tak_home = tak_home
        self.certs_dir = os.path.join(tak_home, "certs")
        self.files_dir = os.path.join(self.certs_dir, "files")
        self.state_dir = state_dir
        self.ca_pass = ca_pass or "atakatak"
        self.cert_pass = cert_pass or self.ca_pass
        self.env = dict(os.environ if env is None else env)
        # makeCert.sh / revokeCert.sh write shared files (crl_index.txt, ca.crl): one at a time
        self.lock = threading.Lock()

    # ------------------------------------------------------------------ dispatch

    def handle_line(self, line):
        try:
            op, args = parse_request(line)
            return {"ok": True, **getattr(self, op)(**args)}
        except HelperError as e:
            return {"ok": False, "error": str(e)}
        except Exception as e:  # never let one request kill the daemon
            log(f"raven-tak-helper: internal error: {e.__class__.__name__}: {e}")
            return {"ok": False, "error": "internal error"}

    # ------------------------------------------------------------------ files and state

    def _file(self, name, extension):
        return os.path.join(self.files_dir, name + extension)

    def _existing(self, name):
        return [ext for ext in CERT_EXTENSIONS if os.path.exists(self._file(name, ext))]

    def _state_path(self):
        return os.path.join(self.state_dir, "issued.json")

    def _load_state(self):
        try:
            with open(self._state_path()) as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_state(self, state):
        try:
            os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
            tmp = self._state_path() + ".tmp"
            with open(tmp, "w") as f:
                json.dump(state, f, indent=1, sort_keys=True)
            os.replace(tmp, self._state_path())
        except OSError as e:
            log(f"raven-tak-helper: could not save {self._state_path()}: {e}")

    def _read_b64(self, path):
        with open(path, "rb") as f:
            return base64.b64encode(f.read()).decode("ascii")

    # ------------------------------------------------------------------ openssl bits

    def _openssl(self, *args):
        result = subprocess.run(
            ["openssl", *args],
            capture_output=True,
            text=True,
            timeout=30,
            env={"PATH": SAFE_PATH, "LANG": "C"},
            stdin=subprocess.DEVNULL,
        )
        if result.returncode != 0:
            raise HelperError("openssl failed: " + (result.stderr or result.stdout).strip()[-300:])
        return result.stdout

    def serial_of(self, pem_path):
        out = self._openssl("x509", "-noout", "-serial", "-in", pem_path)
        return out.strip().partition("=")[2].upper().lstrip("0") or "0"

    def is_revoked(self, serial):
        try:
            with open(os.path.join(self.files_dir, "crl_index.txt")) as f:
                for line in f:
                    fields = line.rstrip("\n").split("\t")
                    if len(fields) >= 4 and fields[0] == "R" and fields[3].upper().lstrip("0") == serial:
                        return True
        except OSError:
            pass
        return False

    def ca_subject(self):
        """STATE/CITY/... from TAK's CA certificate."""
        try:
            out = self._openssl("x509", "-noout", "-subject", "-nameopt", "multiline", "-in", self._file("ca", ".pem"))
        except (HelperError, OSError, subprocess.SubprocessError):
            return {}
        values = {}
        for line in out.splitlines():
            key, sep, value = line.strip().partition(" = ")
            if sep and key.strip() in _SUBJECT_ENV:
                values[_SUBJECT_ENV[key.strip()]] = value.strip()
        return values

    def script_env(self, pass_for_key):
        env = {"PATH": self.env.get("PATH") or SAFE_PATH, "LANG": "C", "HOME": self.env.get("HOME") or self.certs_dir}
        if self.env.get("JAVA_HOME"):
            env["JAVA_HOME"] = self.env["JAVA_HOME"]
        subject = self.ca_subject()
        for key, fallback in (("STATE", "XX"), ("CITY", "XX"), ("ORGANIZATION", ""), ("ORGANIZATIONAL_UNIT", "TAK")):
            value = self.env.get(key) or subject.get(key) or fallback
            if value:
                env[key] = value
        env["CAPASS"] = self.ca_pass
        env["PASS"] = pass_for_key
        return env

    def run_script(self, script, args, pass_for_key):
        path = os.path.join(self.certs_dir, script)
        if not os.path.isfile(path):
            raise HelperError(f"{path} not found")
        bash = shutil.which("bash", path=SAFE_PATH) or "/bin/bash"
        try:
            result = subprocess.run(
                [bash, script, *args],
                cwd=self.certs_dir,
                env=self.script_env(pass_for_key),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=SCRIPT_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            raise HelperError(f"{script} timed out")
        if result.returncode != 0:
            tail = (result.stderr.strip() or result.stdout.strip())[-500:]
            raise HelperError(f"{script} failed (exit {result.returncode}): {tail}")
        return result

    # ------------------------------------------------------------------ ops

    def make_client(self, name):
        with self.lock:
            state = self._load_state()
            existing = self._existing(name)
            if existing:
                if name not in state:
                    raise HelperError(f"a certificate named {name} already exists in TAK Server and was not issued by Raven")
                pem = self._file(name, ".pem")
                if os.path.exists(pem) and self.is_revoked(self.serial_of(pem)):
                    self._archive(name)
                elif os.path.exists(self._file(name, ".p12")) and os.path.exists(pem):
                    return self._client_reply(name, existing=True)
                else:
                    raise HelperError(f"the files of {name} are incomplete in {self.files_dir}")

            if not os.path.exists(self._file("ca", ".pem")):
                raise HelperError("TAK Server has no CA yet (certs/files/ca.pem)")
            self.run_script("makeCert.sh", ["client", name], self.cert_pass)
            if not os.path.exists(self._file(name, ".p12")):
                raise HelperError(f"makeCert.sh did not write files/{name}.p12")

            state[name] = {
                "issued": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                "serial": self.serial_of(self._file(name, ".pem")),
            }
            self._save_state(state)
            log(f"raven-tak-helper: issued client certificate {name}")
            return self._client_reply(name, existing=False)

    def _client_reply(self, name, existing):
        with open(self._file(name, ".pem")) as f:
            pem = f.read()
        return {
            "name": name,
            "p12_b64": self._read_b64(self._file(name, ".p12")),
            "pem": pem,
            "password": self.cert_pass,
            "existing": existing,
        }

    def _archive(self, name):
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
        folder = os.path.join(self.files_dir, "raven-archive", f"{name}-{stamp}")
        os.makedirs(folder, mode=0o700, exist_ok=True)
        for ext in CERT_EXTENSIONS:
            if os.path.exists(self._file(name, ext)):
                os.replace(self._file(name, ext), os.path.join(folder, name + ext))
        trusted = os.path.join(self.files_dir, f"{name}-trusted.pem")
        if os.path.exists(trusted):
            os.replace(trusted, os.path.join(folder, f"{name}-trusted.pem"))
        log(f"raven-tak-helper: archived revoked certificate {name}")

    def revoke(self, name):
        with self.lock:
            pem = self._file(name, ".pem")
            if not os.path.exists(pem):
                raise HelperError(f"no certificate named {name} in {self.files_dir}")
            serial = self.serial_of(pem)
            if self.is_revoked(serial):
                raise HelperError(f"{name} is already revoked")
            # revokeCert.sh unlocks the CA key with PASS
            self.run_script(
                "revokeCert.sh",
                [os.path.join(self.files_dir, name), self._file("ca-do-not-share", ""), self._file("ca", "")],
                self.ca_pass,
            )
            state = self._load_state()
            if name in state:
                state[name]["revoked"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
                self._save_state(state)
            log(f"raven-tak-helper: revoked certificate {name} (serial {serial})")
            return {"serial": serial}

    def truststore(self):
        path = self._file("truststore-root", ".p12")
        if not os.path.exists(path):
            raise HelperError(f"{path} not found")
        return {"p12_b64": self._read_b64(path), "password": self.ca_pass}

    def version(self):
        return {"version": tak_version(self.tak_home)}


def tak_version(tak_home):
    try:
        with open(os.path.join(tak_home, "version.txt")) as f:
            value = f.read().strip()
        if value:
            return value
    except OSError:
        pass
    try:
        with zipfile.ZipFile(os.path.join(tak_home, "takserver.war")) as war:
            value = war.read("WEB-INF/classes/shortver.txt").decode("utf-8", "replace").strip()
        if value:
            return value
    except (OSError, KeyError, zipfile.BadZipFile):
        pass
    for command in (["dpkg-query", "-W", "-f=${Version}", "takserver"], ["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", "takserver"]):
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=15, env={"PATH": SAFE_PATH})
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    return None


# ---------------------------------------------------------------------------------- server


def _peer_uid(sock):
    try:
        creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        return struct.unpack("3i", creds)[1]
    except (OSError, AttributeError):
        return None


class _Handler(socketserver.StreamRequestHandler):
    timeout = 30

    def handle(self):
        try:
            line = self.rfile.readline(MAX_REQUEST + 1)
        except (OSError, socket.timeout):
            return
        if not line:
            return
        if len(line) > MAX_REQUEST:
            reply = {"ok": False, "error": "request too long"}
        else:
            reply = self.server.helper.handle_line(line.decode("utf-8", "replace"))
            op = None
            try:
                op = json.loads(line).get("op")
            except Exception:
                pass
            log(f"raven-tak-helper: op={op!s:.20} uid={_peer_uid(self.connection)} ok={reply.get('ok')}")
        try:
            self.wfile.write((json.dumps(reply) + "\n").encode("utf-8"))
        except OSError:
            pass


class HelperServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, helper, path=None, sock=None):
        self.helper = helper
        if sock is not None:
            socketserver.UnixStreamServer.__init__(self, None, _Handler, bind_and_activate=False)
            self.socket = sock
        else:
            if os.path.exists(path):
                os.unlink(path)
            old = os.umask(0o117)
            try:
                socketserver.UnixStreamServer.__init__(self, path, _Handler)
            finally:
                os.umask(old)


def _systemd_socket():
    """The socket systemd passed us (socket activation), or None."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        return None
    return socket.socket(fileno=3)


def _set_group(path, group):
    if not group:
        return
    try:
        os.chown(path, -1, grp.getgrnam(group).gr_gid)
    except (KeyError, OSError) as e:
        log(f"raven-tak-helper: could not give {path} to group {group}: {e}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Runs TAK Server's certificate scripts for Raven")
    parser.add_argument("--socket", default=os.environ.get("RAVEN_TAK_HELPER_SOCKET", "/run/raven-tak-helper/helper.sock"))
    parser.add_argument("--tak-home", default=os.environ.get("TAK_HOME") or os.environ.get("RAVEN_TAK_HOME") or "/opt/tak")
    parser.add_argument("--state-dir", default=os.environ.get("RAVEN_TAK_HELPER_STATE", "/var/lib/raven-tak-helper"))
    parser.add_argument("--group", default=os.environ.get("RAVEN_TAK_HELPER_GROUP", "raven"))
    args = parser.parse_args(argv)

    helper = Helper(
        args.tak_home,
        args.state_dir,
        ca_pass=os.environ.get("RAVEN_TAK_CA_PASS") or "atakatak",
        cert_pass=os.environ.get("RAVEN_TAK_CERT_PASS") or None,
    )
    sock = _systemd_socket()
    if sock is not None:
        server = HelperServer(helper, sock=sock)
        log("raven-tak-helper: listening on the socket systemd passed")
    else:
        folder = os.path.dirname(args.socket)
        if folder:
            os.makedirs(folder, exist_ok=True)
        server = HelperServer(helper, path=args.socket)
        _set_group(args.socket, args.group)
        log(f"raven-tak-helper: listening on {args.socket}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
