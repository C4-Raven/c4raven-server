"""How a device reaches the server when that is (probably) over a radio.

The server can't see the physical bearer, only signals that point to a radio:

* the connection came in on the plain TCP streaming port (8088) or UDP (8087), which radios and
  radio gateways use because they can't do certificates (phones use TLS on 8089);
* the device's position reports arrive on another device's connection: a radio gateway is
  relaying it;
* the connection comes from an IP radio network an admin added on the Network page
  (radio_networks table: MPU5, Silvus...; the narrowest range containing the address wins);
* the device is a Meshtastic node or a DMR radio bridged in by its gateway (its <takv> platform).

EudHandler records the facts per device in euds.connection_transport / radio_network (the
matched range's CIDR text) / radio_network_id / relayed_by; ``via_radio`` turns them into what
the API shows. The device's address is stored too, in euds.last_ip: admin-only (redacted for
read-only admins), and kept after the device disconnects so the Network page can still
ICMP-ping a lost radio.
"""

import ipaddress
from datetime import datetime, timezone

TRANSPORT_TLS = "tls"
TRANSPORT_TCP = "tcp"
TRANSPORT_UDP = "udp"
# A TAK device (an ATAK phone) that isn't connected itself but is heard over Meshtastic: its
# paired radio carries its PLI and chat across the mesh to a gateway radio (relayed_by), see
# MeshtasticController.note_phone_on_mesh
TRANSPORT_MESH = "mesh"
# How long such a device counts as online after it was last heard: a few missed mesh PLIs
MESH_ONLINE_S = 900

# <takv platform> values of devices that are radios bridged onto the server by a gateway
_RADIO_PLATFORMS = {"Meshtastic": "meshtastic", "DMRCOT": "dmr"}


def _network_attr(network, name):
    if isinstance(network, dict):
        return network.get(name)
    return getattr(network, name, None)


def parse_address(ip):
    """ip (text, maybe with a %zone) as an ip_address, IPv4-mapped IPv6 unwrapped to IPv4, or
    None when it isn't an address."""
    if not ip:
        return None
    try:
        address = ipaddress.ip_address(str(ip).strip().split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address


def match_network(ip, networks):
    """The radio network that contains ip, else None. networks are objects or dicts with "id"
    and "cidr" (a RadioNetwork row or its cached copy). The narrowest prefix wins; on a tie the
    lowest id. IPv4 and IPv6; an IPv4-mapped IPv6 address matches IPv4 networks. Entries whose
    cidr doesn't parse are skipped. Never raises."""
    address = parse_address(ip)
    if address is None or not networks:
        return None
    best = None
    best_key = None
    for network in networks:
        cidr = _network_attr(network, "cidr")
        if not cidr:
            continue
        try:
            parsed = ipaddress.ip_network(str(cidr).strip(), strict=False)
        except ValueError:
            continue
        if parsed.version != address.version or address not in parsed:
            continue
        network_id = _network_attr(network, "id")
        key = (-parsed.prefixlen, network_id if network_id is not None else float("inf"))
        if best_key is None or key < best_key:
            best, best_key = network, key
    return best


def transport_of(is_ssl, is_udp):
    if is_ssl:
        return TRANSPORT_TLS
    if is_udp:
        return TRANSPORT_UDP
    return TRANSPORT_TCP


def network_columns(network):
    """euds.radio_network (the cidr text, kept for via_radio) and radio_network_id for a matched
    network (or None)."""
    if network is None:
        return {"radio_network": None, "radio_network_id": None}
    return {"radio_network": str(_network_attr(network, "cidr")), "radio_network_id": _network_attr(network, "id")}


def connection_facts(is_ssl, is_udp, client_ip, networks):
    """The euds columns describing a device's own (direct) connection. relayed_by is cleared:
    a device on its own connection isn't relayed. networks: as for match_network."""
    facts = {"connection_transport": transport_of(is_ssl, is_udp), "relayed_by": None}
    facts.update(network_columns(match_network(client_ip, networks)))
    return facts


def is_relayed_device_report(event, connection_uid) -> bool:
    """True when event (a BeautifulSoup <event>) is another device's position report carried on
    connection_uid's connection, i.e. a gateway relaying a radio. The connection device's own
    markers, shapes, chat and deletes are not: a marker ATAK places carries <contact> too, but
    also a p-p <link> to its creator and <archive/>, and no <takv>."""
    uid = event.attrs.get("uid")
    if not uid or not connection_uid or uid == connection_uid or uid.endswith("ping"):
        return False
    cot_type = event.attrs.get("type") or ""
    if not cot_type.startswith("a-"):
        return False
    contact = event.find("contact")
    if contact is None or not contact.attrs.get("callsign"):
        return False
    if event.find("takv") is not None:
        return True
    if event.find("archive") is not None:
        return False
    return not any(link.attrs.get("relation") == "p-p" for link in event.find_all("link"))


def on_mesh(eud, now=None) -> bool:
    """The mesh carries this device right now: it has no connection of its own and its radio was
    heard in the last MESH_ONLINE_S. The API's "on_mesh"; the web UI shows such a device as
    connected, with a "Radio" badge."""
    heard = getattr(eud, "mesh_rx_at", None)
    if eud.federated_from or eud.connection_transport != TRANSPORT_MESH or heard is None:
        return False
    heard = heard if heard.tzinfo else heard.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    return (now - heard).total_seconds() <= MESH_ONLINE_S


def via_radio(eud, config, hide_network=False):
    """{"reason": ..., "detail": ...} when the device (probably) reaches the server over a radio,
    else None. Reasons, most specific first: "meshtastic" / "dmr" (bridged radio), "relay"
    (detail: the gateway), "network" (detail: the radio network, None when hide_network),
    "port" (detail: the port, plus "transport": "tcp" or "udp")."""
    if eud.federated_from:
        return None
    if eud.connection_transport == TRANSPORT_MESH:
        return {"reason": "meshtastic", "detail": eud.relayed_by}
    platform_reason = _RADIO_PLATFORMS.get(eud.platform or "")
    if platform_reason:
        return {"reason": platform_reason, "detail": None}
    if eud.relayed_by:
        return {"reason": "relay", "detail": eud.relayed_by}
    if eud.radio_network:
        return {"reason": "network", "detail": None if hide_network else eud.radio_network}
    if eud.connection_transport == TRANSPORT_TCP:
        port = config.get("RAVEN_TCP_STREAMING_PORT", 8088)
        return {"reason": "port", "detail": str(port), "transport": TRANSPORT_TCP}
    if eud.connection_transport == TRANSPORT_UDP:
        port = config.get("RAVEN_UDP_PORT", 8087)
        return {"reason": "port", "detail": str(port), "transport": TRANSPORT_UDP}
    return None
