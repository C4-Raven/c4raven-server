<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/logo-black.png">
    <img src="docs/logo.png" alt="CROW Network by C4 Raven" width="480">
  </picture>
</p>

# CROW: free, self-hosted TAK server (server source)

**CROW is the free, open-source, self-hosted TAK (Team Awareness Kit) server by
C4 Raven**, for ATAK, iTAK, WinTAK and TAKX. This repo is the server itself, in
Python. To install CROW, use
[c4raven-server-setup](https://github.com/C4-Raven/c4raven-server-setup#install)
or follow [How to self-host a TAK server](https://c4-raven.github.io/self-host-tak-server.html),
the full guide with a picture of every screen.

The commands, file names, services and some screens still say `raven` or
**Raven**. That is the same software: CROW.

<p align="center">
  <a href="https://c4-raven.github.io"><img src="https://img.shields.io/badge/docs-c4--raven.github.io-0b7285?style=flat-square" alt="Documentation"></a>
  <a href="https://c4raven.net"><img src="https://img.shields.io/badge/website-c4raven.net-1f2937?style=flat-square" alt="Website"></a>
  <a href="https://discord.gg/CxwzMQChP3"><img src="https://img.shields.io/badge/Discord-join%20the%20chat-5865F2?style=flat-square&logo=discord&logoColor=white" alt="Discord"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue?style=flat-square" alt="License: GPL-3.0-or-later"></a>
  <a href="https://github.com/C4-Raven/c4raven-server-setup/releases/tag/v2.5.29"><img src="https://img.shields.io/badge/release-v2.5.29-2ea44f?style=flat-square" alt="Release v2.5.29"></a>
  <img src="https://img.shields.io/badge/python-3.11%E2%80%933.14-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11–3.14">
  <img src="https://img.shields.io/badge/Ubuntu-24.04%20%7C%2025.10%20%7C%2026.04-E95420?style=flat-square&logo=ubuntu&logoColor=white" alt="Ubuntu 24.04 | 25.10 | 26.04">
  <img src="https://img.shields.io/badge/Rocky%20Linux-9-10B981?style=flat-square&logo=rockylinux&logoColor=white" alt="Rocky Linux 9">
</p>

<p align="center">
  <a href="#features"><strong>Features</strong></a> ·
  <a href="#install"><strong>Install</strong></a> ·
  <a href="#development"><strong>Development</strong></a> ·
  <a href="https://c4-raven.github.io/guide/"><strong>User guide</strong></a> ·
  <a href="CHANGELOG.md"><strong>Changelog</strong></a> ·
  <a href="https://github.com/C4-Raven/c4raven-ui"><strong>CROW web console</strong></a> ·
  <a href="https://discord.gg/CxwzMQChP3"><strong>Discord</strong></a>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/C4-Raven/c4raven-server-setup/master/docs/images/screenshots/dashboard.png" alt="Dashboard: EUDs online and an hour of CPU, memory, disk and network history" width="400">
  <img src="https://raw.githubusercontent.com/C4-Raven/c4raven-server-setup/master/docs/images/screenshots/users.png" alt="Users: online dots, roles, active and website access switches, last IP" width="400">
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/C4-Raven/c4raven-server-setup/master/docs/images/screenshots/network.png" alt="Network page: radio networks, a gateway relaying radios, phones and partner servers" width="400">
  <img src="https://raw.githubusercontent.com/C4-Raven/c4raven-server-setup/master/docs/images/screenshots/users-routing.png" alt="Federation Hub Users routing: local users and one card per partner" width="400">
</p>

<p align="center">
  <sub>Dashboard · Users · Network · Federation Hub Users routing</sub>
</p>

---

The server speaks the TAK protocols to ATAK, iTAK, WinTAK, TAKX and other TAK
clients, stores their data, and serves the REST API that the [web
console](https://github.com/C4-Raven/c4raven-ui) runs on. It runs on your own
Ubuntu or Rocky Linux server, or in Podman or Docker, with or without
internet. New to TAK? Read [what a TAK server
is](https://c4-raven.github.io/what-is-a-tak-server.html), or see [how CROW
compares](https://c4-raven.github.io/compare.html).

> [!TIP]
> **Looking for the guides?** The [User Guide](https://c4-raven.github.io/guide/)
> and FAQ are on the [documentation site](https://c4-raven.github.io). The
> Technical Documentation, the other supporting documents and help are in our
> [Discord server](https://discord.gg/CxwzMQChP3).

## Features

| | |
| --- | --- |
| **Secure by default** | A built-in certificate authority, certificate revocation, login lockout, an audit trail, and optional two-factor login with an authenticator app |
| **Every TAK client** | ATAK, WinTAK, iTAK, TAKAware, TAKX, CloudTAK and PyTAK over TLS. The plain TCP and UDP ports are off by default |
| **One-scan onboarding** | QR-code enrollment for ATAK and WinTAK, even for devices that reach the server by a bare VPN IP; iTAK imports a connection package |
| **Group isolation** | Groups decide who sees whom; data packages never leak between groups |
| **Users online dot** | The Users page shows who is online now; users relayed by a Federation Hub partner show as online with a "Federated from" badge |
| **Live dashboard** | The server samples CPU, memory, disk and network every 10 seconds and keeps the last hour, so the charts have no gap when you come back |
| **Network tab** | A live map of every device heard in the last 24 hours, grouped by radio network, with gateways, the radios they relay, TAK and ICMP ping and disconnect ([docs](docs/radio-network.md)) |
| **Video built in** | Streaming and recording through MediaMTX, playable in the browser; TAKX gets full `rtsp://` addresses |
| **Device management** | ATAK plugin updates (including from a linked TAK.gov account), device profiles, data packages and missions |
| **Remote Clear** | Wipe ATAK on a lost device with a signed command, through the [CROW Remote Clear plugin](https://github.com/C4-Raven/c4raven-clear-plugin) ([download](https://c4-raven.github.io/plugins.html)) |
| **Federation** | Link to other CROW servers and TAK.gov TAK Servers through Federation Hub, managed from the web UI, with **Users routing** to choose exactly who shares with each partner |
| **On top of TAK Server** | Optionally run as the web UI and extras over an existing TAK.gov TAK Server, which keeps its users, groups and certificates ([docs](docs/tak-server-mode.md)) |

What changed in each release is in the [CHANGELOG](CHANGELOG.md). The current
release is **v2.5.29** (21 December 2026).

## Install

Use **[c4raven-server-setup](https://github.com/C4-Raven/c4raven-server-setup)**.
It installs CROW, the web UI, PostgreSQL, RabbitMQ, nginx and MediaMTX with one
command on Ubuntu 24.04, 25.10 or 26.04 or on Rocky / Alma / RHEL 9, from a
`.deb`, in a container, or with no internet at all. You need at least
**20 GB free disk** and 4 GB of memory. First time? Follow
[the full guide with pictures](https://c4-raven.github.io/self-host-tak-server.html).
On Ubuntu:

```
curl -fsSL https://raw.githubusercontent.com/C4-Raven/c4raven-server-setup/master/install.sh | bash
```

Using Federation Hub? Download it from [TAK.gov](https://tak.gov) into
`~/Downloads` **before** installing, and the installer sets it up too.

To update an installed server, use
[c4raven-updater](https://github.com/C4-Raven/c4raven-updater). It backs
everything up first:

```
cd ~/c4raven-updater && git pull --ff-only && ./update.sh
```

## Development

CROW is a Flask app managed with [Poetry](https://python-poetry.org/), for
Python 3.11 to 3.14. It needs PostgreSQL and RabbitMQ to run.

```
poetry install
poetry run raven            # web app and REST API
poetry run eud_handler      # TAK device listener (TCP / TLS / UDP)
poetry run cot_parser       # CoT persistence worker
poetry run fedhub_bridge    # Federation Hub bridge
poetry run raven_tak_feed   # TAK Server mode only: CoT feed from TAK Server
```

Run the tests with:

```
poetry run pytest
```

| Document | What it covers |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | Processes, groups and visibility, the Federation Hub proxy, development |
| [docs/radio-network.md](docs/radio-network.md) | The Network page: radio networks, device health, probes, privacy, API |
| [docs/tak-server-mode.md](docs/tak-server-mode.md) | CROW on an existing TAK.gov TAK Server |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each release |

The version comes from the latest `vX.Y.Z` git tag.

## Related repos

| Repo | What it is |
| --- | --- |
| [c4raven-server-setup](https://github.com/C4-Raven/c4raven-server-setup) | **Start here.** Installers, requirements, connecting devices, FAQ |
| [c4raven-ui](https://github.com/C4-Raven/c4raven-ui) | The CROW web console |
| [c4raven-updater](https://github.com/C4-Raven/c4raven-updater) | Update an existing CROW server in one command |
| [federation-hub-setup](https://github.com/C4-Raven/federation-hub-setup) | Install TAK Server Federation Hub, online or offline |
| [c4raven-clear-plugin](https://github.com/C4-Raven/c4raven-clear-plugin) | ATAK plugin for Remote Clear |
| [c4-raven.github.io](https://github.com/C4-Raven/c4-raven.github.io) | The [documentation site](https://c4-raven.github.io) and [free ATAK plugins](https://c4-raven.github.io/plugins.html) |

## Community and support

- **Docs**: user guide, install and FAQ: [c4-raven.github.io](https://c4-raven.github.io)
- **Discord**: questions, help and release news: [discord.gg/CxwzMQChP3](https://discord.gg/CxwzMQChP3)
- **Website**: [c4raven.net](https://c4raven.net)
- **Instagram**: [@c4ravenofficial](https://www.instagram.com/c4ravenofficial/)
- **Email**: [support@c4raven.net](mailto:support@c4raven.net)
- **Security issues**: please email rather than posting in Discord, so a fix
  can ship before the details are public

## License

GPL-3.0-or-later (see [LICENSE](LICENSE)).

CROW began as a fork of [OpenTAKServer](https://github.com/brian7704/OpenTAKServer)
by Brian Wallen and contributors (GPL-3.0), and we thank them for the
foundation. Since August 2026, C4 Raven has rewritten and extended almost all
of the code, and added its own Federation Hub support, security features,
onboarding and a redesigned web interface. The Federation Hub integration is
C4 Raven's own work, not part of OpenTAKServer. See [NOTICE](NOTICE).

ATAK, iTAK, WinTAK and TAK are products of the TAK Product Center; C4 Raven is
not affiliated with or endorsed by it.
