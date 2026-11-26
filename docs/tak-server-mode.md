# Raven on TAK Server ("TAK Server mode")

A second Raven build for people who already run a TAK.gov TAK Server (5.x, tested target 5.8)
and want the Raven UI and Raven's extra functions on top. **TAK Server is not modified**: its
users, groups, certificates, CA, CoreConfig policy, missions and data packages stay where they are.
Raven installs beside it on the same box and works through TAK's own interfaces.

Switch: `RAVEN_TAK_SERVER_MODE=True` (config key, see `raven/defaultconfig.py`, "TAK Server mode").
Helper: `from raven.tak import tak_mode` -> `tak_mode()` inside an app context.

## Who owns what

| Data / function | Source of truth in TAK mode | How Raven reaches it |
|---|---|---|
| EUD users (file auth) | TAK `UserAuthenticationFile.xml` | `/Marti/api/user-management/api/*` (8443, admin cert) |
| LDAP users/groups | TAK's LDAP | `/Marti/api/ldap-user-management/*` (read; write only if TAK says writable) |
| Groups, IN/OUT membership | TAK | `/Marti/api/groups/*`, `/Marti/api/user-management/api/update-groups` |
| Client certificates | TAK CA (`/opt/tak/certs/files`) | list/revoke/download: `/Marti/api/certadmin/cert/*`; issue: raven-tak-helper (below) |
| Device enrollment / QR | TAK 8446 enrollment + 8089 TLS | QR strings point at TAK host:8446 / 8089 |
| Connected EUDs | TAK | `/Marti/api/subscriptions/all`, `/Marti/api/contacts/all` + CoT feed |
| Live map, CASEVAC, chat history, EUD positions | TAK CoT stream | `raven-tak-feed` -> RabbitMQ -> existing `cot_parser` -> Raven DB (cache) |
| Missions, data packages | TAK | `/Marti/api/missions*`, `/Marti/sync/*`, `/Marti/api/files/*` |
| Device profiles | TAK | `/Marti/api/device/profile*` |
| Video connections list seen by EUDs | TAK | `/Marti/api/video*`; Raven's mediamtx streams are published into it |
| Federation (TAK's own) | TAK CoreConfig/FederationApi | `/Marti/api/federate*`, read-only in v1 |
| Policy (CoreConfig, filtering, retention) | TAK | read-only views; Raven never rewrites CoreConfig |
| Web admin accounts | Raven DB | as today, plus optional login with a TAK account (below) |
| Video streams/recordings (mediamtx), Remote Clear, Meshtastic, Supporting Documents, TAK.gov link, plugin update packages, Federation Hub page, security audit, error logs | Raven DB / Raven services | as today (outbound CoT goes through raven-tak-feed) |

Rule for the Raven API: **keep the same routes and response shapes** the UI already uses. In TAK
mode the handler calls the TAK adapter instead of Raven's DB. Extra fields may be added; nothing
the UI reads is removed. An action TAK can't do answers `409 {"success": false, "error": "...",
"tak_mode": true}` and is left out of `capabilities` (below) so the UI hides it.

## What TAK mode leaves out

The TAK build is the web UI and Raven's extras only. Raven's own TAK server is not installed or
served, because TAK Server does it:

- no `eud_handler` units and no listener on 8088/8089 (or any other TAK port);
- no Raven Marti API: the Marti blueprints are not registered, and the web port answers 404 for
  `/Marti` (devices use TAK's own 8443);
- no Raven CA: none is created at start-up, `flask raven create-ca` / `issue-certificate` /
  `issue-server-certificate` refuse, the CRL refresh job does nothing, and no `raven-crl-reload`
  units are installed. The web UI and mediamtx use a self-signed certificate
  (`$RAVEN_DATA_FOLDER/tak/web.pem`, `tak_web_cert` in the setup repo's `lib/tak.sh`); a converted
  install keeps its old server certificate there;
- no device enrollment or onboarding: `POST /api/atak_qr_string`, `POST /api/vpn_qr_string` and
  `GET /api/itak_qr_string` answer 409, `/api/onboard/*` answers 404, and the UI offers only the
  certificate package (issued by TAK through `raven-tak-helper`);
- no Raven-mode nginx sites (8443/8446/8080 and the enrollment sites) in the `c4raven-tak` package;
- Raven's group-membership expiry job does nothing (TAK owns the groups).

## Services on the box (TAK mode)

| Unit | Runs | Notes |
|---|---|---|
| `raven.service` | web/API (gunicorn/eventlet as today) | listens 127.0.0.1:8081 behind nginx |
| `cot_parser.service` | unchanged | consumes RabbitMQ as today |
| `raven-tak-feed.service` | `raven.tak.feed:main` (console script `raven_tak_feed`) | NEW. TLS client to TAK 127.0.0.1:8089 with the Raven admin cert; publishes received CoT to RabbitMQ exactly like eud_handler does (so cot_parser works unchanged) and sends Raven's outbound CoT (Remote Clear, Meshtastic, video announcements, etc.) to TAK |
| `raven-tak-helper.socket` + `raven-tak-helper@.service` or a simple `raven-tak-helper.service` | `raven/tak/helper/raven_tak_helper.py` with system python3, **User=tak** | NEW. Unix socket `/run/raven-tak-helper/helper.sock` (group `raven`, 0660). Narrow ops only, see below. Needed because raven.service has NoNewPrivileges (no sudo) |
| `mediamtx.service`, `rabbitmq-server`, nginx | as today | RabbitMQ and mediamtx API on loopback |
| `eud_handler.service`, `eud_handler_ssl.service` | **NOT installed / disabled** | TAK owns 8089/8088 |

Raven does not serve Marti to EUDs in TAK mode: no 8080/8088/8089/8446/8443 listeners from Raven.

### Ports
TAK uses 8089, 8443, 8444, 8446, 9000, 9001 (fed), 9100-9102 (fed hub). Raven's web UI is nginx
HTTPS on a port the installer asks for: default **443** if free, else **9443**. mediamtx keeps its
usual ports (8554, 8322, 1935, 8888, 8889, 8189/udp) unless taken. The installer must check every
port before use and never take a TAK port.

### Database
Raven uses its own database `raven` with its own role. If PostgreSQL is already running (TAK's
cluster), create the role and database there and touch nothing else (never `martidb`, never TAK's
pg_hba lines; add one `raven` line only if needed). Docker: separate postgres container.

## Credentials Raven uses

The installer creates a dedicated admin client cert `raven-admin` with TAK's own tools, as user tak:
`cd /opt/tak/certs && ./makeCert.sh client raven-admin` then
`java -jar /opt/tak/utils/UserManager.jar certmod -A /opt/tak/certs/files/raven-admin.pem`.
It copies into `$RAVEN_DATA_FOLDER/tak/` (owner raven, 0600 for the key):
`raven-admin.pem`, `raven-admin.key` (decrypted from TAK's key with the CA/cert password, default
`atakatak`, asked if different), `tak-ca.pem` (from `/opt/tak/certs/files/ca.pem`). It may instead
use an existing admin cert if the user asks. Config keys: `RAVEN_TAK_ADMIN_CERT/KEY`, `RAVEN_TAK_CA_CERT`.

## raven-tak-helper protocol

One JSON object per line over the unix socket, one reply line. Ops (nothing else):
- `{"op":"make_client","name":"<cn>"}` -> runs `makeCert.sh client <cn>` in `$TAK_HOME/certs`;
  reply `{"ok":true,"p12_b64":"...","pem":"...","name":"<cn>"}`
- `{"op":"revoke","name":"<cn>"}` -> `revokeCert.sh` for that cert; reply `{"ok":true}`
- `{"op":"truststore"}` -> `{"ok":true,"p12_b64":"<truststore-root.p12>"}`
- `{"op":"version"}` -> TAK version string from `$TAK_HOME/version.txt` or the package
Names are validated `^[A-Za-z0-9._-]{1,64}$`. Errors: `{"ok":false,"error":"..."}`. Stdlib only.
Server-side wrapper: `raven/tak/helper_client.py` (`call(op, **kw)`), raises `TakApiError`.

## Web login

The installer asks whether to create a new Raven admin account (as the normal installer does).
Independently, with `RAVEN_TAK_LOGIN_ENABLE` on, a username/password that isn't a Raven account
is checked against TAK: `GET https://<tak>:8446/Marti/api/tls/config` with HTTP Basic auth (no
client cert). 200 = valid TAK credentials. The user's TAK groups/role (`/Marti/api/user-management/api/get-groups-for-user`,
or ROLE_ADMIN from `/Marti/api/groups` / user file) decide: TAK admins (ROLE_ADMIN) become Raven
`administrator`, others get no web access unless a Raven admin grants it. A Raven user row is
created/linked on first login (marked `source="tak"`) so 2FA, lockout and audit keep working.

## API additions (contract for the UI)

- `GET /api/features` adds: `takServer: bool` and, when true,
  `tak: {"login": bool, "capabilities": [..], "version": "5.8-RELEASE-69" | null}`.
- Capability strings (present = supported): `users.create`, `users.delete`, `users.password`,
  `users.groups`, `groups.edit`, `certs.create`, `certs.revoke`, `certs.download`,
  `eud.disconnect`, `missions.edit`, `datapackages.delete`, `profiles.edit`, `video.edit`,
  `federation.view`, `policy.view`. The UI hides controls whose capability is missing.
- `GET /api/tak/status` -> `{"connected": bool, "url": str, "version": str|null, "node_id": str|null,
  "error": str|null, "feed": {"connected": bool, "since": iso|null, "error": str|null},
  "admin_cert_expires": iso|null, "auth": "file"|"ldap"|"file+ldap"|null}` (admin only).
- `GET /api/tak/overview` -> status plus `inputs: [{name, protocol, port, auth}]`,
  `security: {...}`, `filtering: {...}` (read-only CoreConfig summary).
- `GET /api/tak/federation` -> `{"federates": [...], "outgoing": [...], "ca_groups": [...]}` read-only.
- Users list items gain `source: "tak"|"raven"`, `groups_in: [str]`, `groups_out: [str]`, and
  `web_access: bool`. Groups items gain `direction` where TAK gives it.
- Certificate items gain `source: "tak"` and TAK's `hash`/`serialNumber`; revoke by `hash`.
- `/api/video_streams` items gain `origin: "tak"|"raven"` (`"tak"` = a TAK video connection).
- `GET /api/tak/status`, `/overview` and `/federation` use the read-only admin area `tak_server`.
- Things that only make sense for Raven's own CoT server (`/api/ssl/start|stop`, `/api/tcp/start|stop`,
  Raven CA truststore, enrollment-block settings) answer 409 in TAK mode; the UI hides them.

## Builds

Same server + UI source; packaging sets TAK mode. Artifacts (setup repo):
- `c4raven-tak_<ver>_amd64.deb` (Conflicts: c4raven-server) + offline bundle `c4raven-tak-offline_<ver>_<codename>_amd64.tar`
- `c4raven-tak-<ver>.el9/el10.x86_64.rpm` (SELinux aware: TAK ships a policy; Raven needs
  `httpd_can_network_connect` for nginx->127.0.0.1:8081 and a port label for its UI port)
- Docker: `c4raven-tak` image + `docker-compose.tak.yml` that joins the TAK Server docker release's
  network and mounts its `tak/certs/files`.
- Script install: `install-tak.sh` (same style and the same questions as `install.sh`).

Install flow (all three): detect TAK Server (`/opt/tak`, `takserver` service/package, version) and stop if
absent; detect an existing Raven install (`/crw/raven`, `/opt/raven`, `~/raven`, `raven.service`,
`c4raven-server` package) and offer to convert it to TAK mode in place (keep its DB/extras, stop and
disable eud_handler*); ask the normal Raven questions (domain, web map, Meshtastic, Turnstile, ...)
plus UI port and admin-account creation; create the raven-admin cert; never restart or reconfigure
takserver itself. Uninstall removes Raven only (the raven-admin cert stays listed in TAK; print how
to revoke it).
