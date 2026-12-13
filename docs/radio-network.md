# Network page

The admin page **Network** shows every local device heard in the last 24 hours, grouped
by the radio network it comes from. Federated devices are not shown. The page is not available
in TAK Server mode: there, `/api/radio/*` answers 404 `{"error": "not_available"}`.

## Radio networks

A radio network is an address range that IP radios (MPU5, Silvus, TrellisWare, Harris...) hand
out, with a name and an optional radio type. A device that connects from inside a range is
grouped under it, even a phone that uses a certificate.

- Enter a range (`10.20.0.0/16`, `fd00::/64`) or one address (`10.20.1.5`, saved as `/32`).
- When ranges overlap, the narrower one wins. On a tie, the older network wins.
- Relayed devices follow their gateway's network.
- Devices on the plain TCP/UDP port that are outside every range show as "unmatched". Other
  devices show as "internet".
- Ranges wider than `/8` (IPv4) or `/32` (IPv6) are refused. Very large ranges and public
  ranges are allowed, with a warning.
- Saving or removing a range regroups the devices straight away. Nothing is disconnected.

## Device health

- **Live:** heard in the last 60 s.
- **Stale:** heard 60 s to 10 min ago.
- **Lost:** not heard for over 10 min.

## Probes

| Action | What it does |
|---|---|
| TAK ping | The server sends the device a `t-x-c-t` over its own connection, or over its gateway's connection for a relayed device. It waits up to 10 s. "traffic" means the device sent no reply but did send other data during the wait. |
| ICMP ping | Three echo requests to the device's **stored** last address (`euds.last_ip`), 1 s apart. The address is never taken from the request. |
| Ping all | TAK-pings a network's devices one at a time, at least 1 s apart. You can cancel it. Results are kept for 10 minutes. |
| Disconnect | Closes the device's connection, or its gateway's connection for a relayed device. The gateway's relayed devices drop off with it. Most devices reconnect on their own. |

Probes are limited to one per device every 15 s and 10 per 10 s across the server. Every ping
and disconnect is recorded in the audit log, in category `radio`.

ICMP ping uses an unprivileged ICMP socket, so the service user's group must be inside
`net.ipv4.ping_group_range`. If it isn't, ICMP ping shows as unavailable
(`icmp_available: false`) and requests get 503 `icmp_unavailable`.

## Privacy and access

Raven stores the address each device last connected from (`euds.last_ip`). It keeps the
address after the device disconnects, so that a lost radio can still be pinged.

- Full administrators can do everything.
- Read-only admins with the `radio_network` area can view the page only. Addresses and ranges
  come back as `null`, every action is disabled, and every write gets 403.
- Read-only admins see federation partner names only if they also have the
  `federation_hub` area.

## API

All routes are under `/api/radio`. Errors look like
`{"error": "<code>", "message": "...", ...}`.

| Route | Who |
|---|---|
| `GET /networks`, `GET /topology`, `GET /jobs/<id>` | admins, read-only admins (`radio_network`) |
| `POST /networks`, `PUT/DELETE /networks/<id>`, `POST /networks/preview` | admins |
| `POST /devices/<uid>/ping` `{"method": "tak"\|"icmp"}` | admins |
| `POST /networks/<id>/ping_all` `{"method": "tak"}`, `DELETE /jobs/<id>` | admins |
| `POST /devices/<uid>/disconnect` | admins |

The code is in `raven/blueprints/raven_api/radio_api.py` and `raven/radio_probe.py`. Matching
an address to a network is `raven/radio_link.py` (`match_network`).
