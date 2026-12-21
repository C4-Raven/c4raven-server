<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/logo-black.png">
    <img src="docs/logo.png" alt="CROW Network by C4 Raven" width="480">
  </picture>
</p>

<h3 align="center">The security-hardened TAK server</h3>

<p align="center">
  Run your own Team Awareness Kit server for ATAK, iTAK, WinTAK and TAKX —
  with 2FA, a built-in certificate authority and a modern web UI.
</p>

<p align="center">
  <a href="https://c4raven.net"><img src="https://img.shields.io/badge/website-c4raven.net-1f2937?style=flat-square" alt="Website"></a>
  <a href="https://discord.gg/CxwzMQChP3"><img src="https://img.shields.io/badge/Discord-join%20the%20chat-5865F2?style=flat-square&logo=discord&logoColor=white" alt="Discord"></a>
  <a href="https://www.instagram.com/c4ravenofficial/"><img src="https://img.shields.io/badge/Instagram-c4ravenofficial-E4405F?style=flat-square&logo=instagram&logoColor=white" alt="Instagram"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue?style=flat-square" alt="License: GPL-3.0-or-later"></a>
  <img src="https://img.shields.io/badge/python-3.11%E2%80%933.14-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11–3.14">
  <img src="https://img.shields.io/badge/Ubuntu-24.04%20%7C%2025.10%20%7C%2026.04-E95420?style=flat-square&logo=ubuntu&logoColor=white" alt="Ubuntu 24.04 | 25.10 | 26.04">
</p>

<p align="center">
  <a href="https://github.com/C4-Raven/c4raven-server-setup"><strong>Install</strong></a> ·
  <a href="https://github.com/C4-Raven/c4raven-updater"><strong>Update</strong></a> ·
  <a href="https://github.com/C4-Raven/c4raven-server-setup/blob/master/CHANGELOG.md"><strong>Changelog</strong></a> ·
  <a href="https://github.com/C4-Raven/c4raven-ui"><strong>Raven UI</strong></a> ·
  <a href="https://discord.gg/CxwzMQChP3"><strong>Discord</strong></a> ·
  <a href="#community-and-support"><strong>Support</strong></a>
</p>

---

# Raven

Raven is the security-hardened TAK (Team Awareness Kit) server behind
[C4 Raven](https://c4raven.net), with the
[Raven UI](https://github.com/C4-Raven/c4raven-ui) web interface.

> [!TIP]
> **Looking for the guides and support?** The User Guide, the Technical
> Documentation, the other supporting documents and help are all in our
> [Discord server](https://discord.gg/CxwzMQChP3).

| | |
| --- | --- |
| 🔐 **Secure by default** | Two-factor login (authenticator app), built-in certificate authority, login lockout, audit trail |
| 📱 **Every TAK client** | ATAK, WinTAK, iTAK, TAKAware, TAKX, CloudTAK and PyTAK over TCP, TLS and UDP |
| 📷 **One-scan onboarding** | QR-code enrollment, even for devices reaching the server by a bare VPN IP |
| 🗂️ **Group isolation** | Groups decide who sees whom; data packages never leak between groups |
| 🧩 **Device management** | ATAK plugin updates (including from a linked TAK.gov account), device profiles, remote clear, a live online dot per user |
| 📊 **Live dashboard** | CPU, memory, disk and network charts, with the last hour kept by the server |
| 🎥 **Video built in** | Streaming and recording through MediaMTX, playable in the browser |
| 🌐 **Federation ready** | Link to other Raven and TAK servers through Federation Hub, managed from the web UI |

## Install

Follow [c4raven-server-setup](https://github.com/C4-Raven/c4raven-server-setup).
It installs on Ubuntu 24.04, 25.10 or 26.04 with one command, from a `.deb`, on
Rocky / RHEL 9, or with no internet. You need at least **20 GB free disk**
and 4 GB of memory.

Using Federation Hub? Download it from [TAK.gov](https://tak.gov) into
`~/Downloads` **before** installing, and the installer sets it up too.

## Update

Use [c4raven-updater](https://github.com/C4-Raven/c4raven-updater). It
backs everything up first:

```
cd ~/c4raven-updater && git pull --ff-only && ./update.sh
```

What changed in each release is announced on
[Discord](https://discord.gg/CxwzMQChP3) and listed in the
[changelog](https://github.com/C4-Raven/c4raven-server-setup/blob/master/CHANGELOG.md).

## For developers

How the server is built (processes, groups and visibility, the Federation
Hub proxy, running the tests) is in [docs/architecture.md](docs/architecture.md).

## Community and support

- **Discord**: questions, help and release news: [discord.gg/CxwzMQChP3](https://discord.gg/CxwzMQChP3)
- **Website**: [c4raven.net](https://c4raven.net)
- **Instagram**: [@c4ravenofficial](https://www.instagram.com/c4ravenofficial/)
- **Email**: [support@c4raven.net](mailto:support@c4raven.net)
- **Security issues**: please email rather than posting in Discord, so a fix
  can ship before the details are public

## License

GPL-3.0-or-later (see [LICENSE](LICENSE)).

Raven is built on [OpenTAKServer](https://github.com/brian7704/OpenTAKServer)
by Brian Wallen and contributors (GPL-3.0), with our thanks, and has been
substantially extended by C4 Raven since August 2026. See [NOTICE](NOTICE).
