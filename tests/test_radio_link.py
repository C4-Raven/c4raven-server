""""Connected via radio": what EudHandler records per device (euds.connection_transport,
radio_network, relayed_by), how raven.radio_link turns it into via_radio, and the migration.

Uses the minimal app and socket-less handler from tests/test_eud_stream_auth.py."""

import importlib.util
import os
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from bs4 import BeautifulSoup

from raven import radio_link
from raven.eud_handler import EudHandler as eud_module
from raven.extensions import db
from raven.models.AuditEvent import AuditEvent  # noqa: F401 (create_all needs the table)
from raven.models.EUD import EUD
from tests.test_eud_stream_auth import app  # noqa: F401 (app is a fixture)
from tests.test_eud_udp import _udp_handler
from tests.test_sec_dev_eud import _Handler, _connect

T = "2026-11-15T10:00:00.000Z"


@pytest.fixture(autouse=True)
def _fresh_radio_networks():
    """Each handler process caches the radio networks; tests share one process."""
    eud_module.invalidate_radio_networks()
    yield
    eud_module.invalidate_radio_networks()


GATEWAY = "GW-goTenna-1"


def _sa(uid, callsign, platform="ATAK-CIV", takv=True):
    takv_tag = f'<takv device="Pixel" os="34" platform="{platform}" version="5.6"/>' if takv else ""
    return (
        f'<event version="2.0" uid="{uid}" type="a-f-G-U-C" how="m-g" time="{T}" start="{T}" '
        f'stale="{T}"><point lat="1" lon="2" hae="0" ce="9" le="9"/><detail>{takv_tag}'
        f'<contact callsign="{callsign}" endpoint="*:-1:stcp"/></detail></event>'
    )


def _marker(uid, creator_uid):
    """A friendly-unit marker the way ATAK sends one it placed: <contact>, a p-p link to its
    creator and <archive/>, no <takv>."""
    return (
        f'<event version="2.0" uid="{uid}" type="a-f-G-U-C" how="h-g-i-g-o" time="{T}" start="{T}" '
        f'stale="{T}"><point lat="1" lon="2" hae="0" ce="9" le="9"/><detail>'
        f'<contact callsign="F.15.101500"/><link uid="{creator_uid}" relation="p-p" '
        f'type="a-f-G-U-C" parent_callsign="GW"/><archive/></detail></event>'
    )


def _chat(sender_uid):
    return (
        f'<event version="2.0" uid="GeoChat.{sender_uid}.All Chat Rooms.1" type="b-t-f" how="h-g-i-g-o" '
        f'time="{T}" start="{T}" stale="{T}"><point lat="1" lon="2" hae="0" ce="9" le="9"/><detail>'
        f'<__chat chatroom="All Chat Rooms" senderCallsign="GW"/><contact callsign="GW"/></detail></event>'
    )


def _tcp(app, ip="192.0.2.10"):
    h = _Handler(app)
    h.is_ssl = False
    h.client_address = (ip, 40000)
    return h


def _add(app, uid, **values):
    with app.app_context():
        db.session.add(EUD(uid=uid, **values))
        db.session.commit()


def _row(app, uid):
    with app.app_context():
        eud = db.session.query(EUD).filter_by(uid=uid).one_or_none()
        if eud is None:
            return None
        return SimpleNamespace(**{c.name: getattr(eud, c.name) for c in EUD.__table__.columns})


def _via(app, uid, hide_network=False):
    with app.app_context():
        eud = db.session.query(EUD).filter_by(uid=uid).one()
        return radio_link.via_radio(eud, app.config, hide_network=hide_network)


# ---------------------------------------------------------------- transport


def test_tls_phone_is_not_via_radio(app):
    h = _connect(app, "alice")
    h.handle_cot(_sa("ANDROID-alice", "ALICE"))
    row = _row(app, "ANDROID-alice")
    assert row.connection_transport == "tls"
    assert row.radio_network is None and row.relayed_by is None
    assert _via(app, "ANDROID-alice") is None


def test_device_on_plain_tcp_port_is_via_radio(app):
    h = _tcp(app)
    h.handle_cot(_sa("RADIO-1", "RADIO 1"))
    assert _row(app, "RADIO-1").connection_transport == "tcp"
    assert _via(app, "RADIO-1") == {"reason": "port", "detail": "8088", "transport": "tcp"}


def test_tcp_port_shown_is_the_configured_one(app):
    app.config["RAVEN_TCP_STREAMING_PORT"] = 18088
    _tcp(app).handle_cot(_sa("RADIO-1", "RADIO 1"))
    assert _via(app, "RADIO-1")["detail"] == "18088"


def test_udp_datagram_never_marks_a_row(app):
    """UDP is unauthenticated and spoofable: it changes no row, the radio facts included."""
    _add(app, "ANDROID-u", callsign="U", connection_transport="tls", last_status="Disconnected")
    handler = _udp_handler(app, _sa("ANDROID-u", "U"))
    handler.handle()
    handler.close_connection()
    assert _row(app, "ANDROID-u").connection_transport == "tls"


def test_udp_transport_is_shown_as_the_udp_port():
    row = SimpleNamespace(
        federated_from=None, platform="ATAK-CIV", relayed_by=None, radio_network=None, connection_transport="udp"
    )
    assert radio_link.via_radio(row, {"RAVEN_UDP_PORT": 8087}) == {
        "reason": "port",
        "detail": "8087",
        "transport": "udp",
    }
    assert radio_link.connection_facts(False, True, "192.0.2.1", [])["connection_transport"] == "udp"


# ---------------------------------------------------------------- gateway relaying


def test_relayed_device_records_gateway_callsign(app):
    _add(app, "ANDROID-r1", callsign="R1", last_status="Disconnected", connection_transport="tls")
    _add(app, "RADIO-r2", callsign="R2")
    gw = _tcp(app)
    gw.handle_cot(_sa(GATEWAY, "GW"))
    gw.handle_cot(_sa("ANDROID-r1", "R1"))
    gw.handle_cot(_sa("RADIO-r2", "R2", takv=False))  # bare radio PLI: contact, no takv, no link
    assert _row(app, "ANDROID-r1").relayed_by == "GW"
    assert _row(app, "RADIO-r2").relayed_by == "GW"
    assert _via(app, "ANDROID-r1") == {"reason": "relay", "detail": "GW"}
    # Still published as before
    assert gw.published == [GATEWAY, "ANDROID-r1", "RADIO-r2"]


def test_relay_never_creates_a_row(app):
    gw = _tcp(app)
    gw.handle_cot(_sa(GATEWAY, "GW"))
    gw.handle_cot(_sa("ANDROID-unknown", "NOBODY"))
    assert _row(app, "ANDROID-unknown") is None


def test_gateways_own_markers_and_chat_are_not_relays(app):
    _add(app, "marker-1", callsign="M1")
    _add(app, f"GeoChat.{GATEWAY}.All Chat Rooms.1")
    gw = _tcp(app)
    gw.handle_cot(_sa(GATEWAY, "GW"))
    gw.handle_cot(_marker("marker-1", GATEWAY))
    gw.handle_cot(_chat(GATEWAY))
    assert _row(app, "marker-1").relayed_by is None
    assert _row(app, f"GeoChat.{GATEWAY}.All Chat Rooms.1").relayed_by is None
    assert _row(app, GATEWAY).relayed_by is None


def test_device_with_its_own_live_connection_is_not_a_relay(app):
    """Gateways echo a phone's SA back; the phone's own connection owns its row."""
    _add(app, "ANDROID-live", callsign="LIVE", last_status="Connected", connection_transport="tls")
    gw = _tcp(app)
    gw.handle_cot(_sa(GATEWAY, "GW"))
    gw.handle_cot(_sa("ANDROID-live", "LIVE"))
    assert _row(app, "ANDROID-live").relayed_by is None


def test_federated_device_is_not_a_relay(app):
    _add(app, "ANDROID-fed", callsign="FED", federated_from="partner-1")
    gw = _tcp(app)
    gw.handle_cot(_sa(GATEWAY, "GW"))
    gw.handle_cot(_sa("ANDROID-fed", "FED"))
    assert _row(app, "ANDROID-fed").relayed_by is None
    assert _via(app, "ANDROID-fed") is None


def test_rf_bridge_connection_is_not_a_gateway(app):
    """A Meshtastic/DMR bridge connection's uid is a radio node, not a gateway."""
    _add(app, "DMR-2", callsign="RADIO 2")
    h = _tcp(app)
    h.handle_cot(_sa("DMR-1", "RADIO 1", platform="DMRCOT"))
    h.handle_cot(_sa("DMR-2", "RADIO 2", platform="DMRCOT"))
    assert _row(app, "DMR-2").relayed_by is None


def test_relay_is_looked_at_once_a_minute_and_written_on_change(app, monkeypatch):
    _add(app, "ANDROID-r1", callsign="R1")
    gw = _tcp(app)
    gw.handle_cot(_sa(GATEWAY, "GW"))
    gw.handle_cot(_sa("ANDROID-r1", "R1"))
    with app.app_context():
        db.session.query(EUD).filter_by(uid="ANDROID-r1").update({"relayed_by": "OTHER"})
        db.session.commit()
    gw.handle_cot(_sa("ANDROID-r1", "R1"))
    assert _row(app, "ANDROID-r1").relayed_by == "OTHER"  # not looked at again yet
    monkeypatch.setattr(eud_module, "RELAY_RECHECK_SECONDS", 0)
    gw.handle_cot(_sa("ANDROID-r1", "R1"))
    assert _row(app, "ANDROID-r1").relayed_by == "GW"


def test_direct_connection_clears_relayed_by(app):
    _add(app, "ANDROID-alice", relayed_by="GW", last_status="Disconnected")
    _connect(app, "alice").handle_cot(_sa("ANDROID-alice", "ALICE"))
    row = _row(app, "ANDROID-alice")
    assert row.relayed_by is None and row.connection_transport == "tls"


def test_relay_beats_network_and_port():
    row = SimpleNamespace(
        federated_from=None, platform="ATAK-CIV", relayed_by="GW", radio_network="10.0.0.0/8", connection_transport="tcp"
    )
    assert radio_link.via_radio(row, {})["reason"] == "relay"
    row.relayed_by = None
    assert radio_link.via_radio(row, {})["reason"] == "network"


def test_is_relayed_device_report_needs_a_device_position():
    def event(xml):
        return BeautifulSoup(xml, "xml").find("event")

    assert radio_link.is_relayed_device_report(event(_sa("B", "B")), "A")
    assert not radio_link.is_relayed_device_report(event(_sa("A", "A")), "A")
    assert not radio_link.is_relayed_device_report(event(_marker("m", "A")), "A")
    assert not radio_link.is_relayed_device_report(event(_chat("A")), "A")
    assert not radio_link.is_relayed_device_report(event(_sa("B-ping", "B")), "A")
    assert not radio_link.is_relayed_device_report(event(_sa("B", "B")), None)


# ---------------------------------------------------------------- radio IP networks


def _network(app, name, cidr):
    from raven.eud_handler.EudHandler import invalidate_radio_networks
    from raven.models.RadioNetwork import RadioNetwork

    with app.app_context():
        row = RadioNetwork(name=name, cidr=cidr)
        db.session.add(row)
        db.session.commit()
        network_id = row.id
    invalidate_radio_networks()
    return network_id


def test_device_inside_a_radio_network_is_via_radio(app):
    network_id = _network(app, "MPU5 mesh", "10.20.0.0/16")
    h = _connect(app, "alice")
    h.client_address = ("10.20.3.4", 40000)
    h.handle_cot(_sa("ANDROID-alice", "ALICE"))
    row = _row(app, "ANDROID-alice")
    assert row.connection_transport == "tls" and row.radio_network == "10.20.0.0/16"
    assert row.radio_network_id == network_id
    assert _via(app, "ANDROID-alice") == {"reason": "network", "detail": "10.20.0.0/16"}
    assert _via(app, "ANDROID-alice", hide_network=True) == {"reason": "network", "detail": None}
    # The address is kept (admin-only) so a lost radio can still be pinged
    assert row.last_ip == "10.20.3.4"


def test_device_outside_the_radio_networks_is_not(app):
    _network(app, "MPU5 mesh", "10.20.0.0/16")
    _connect(app, "alice").handle_cot(_sa("ANDROID-alice", "ALICE"))  # from 192.0.2.10
    row = _row(app, "ANDROID-alice")
    assert row.radio_network is None and row.radio_network_id is None
    assert _via(app, "ANDROID-alice") is None


def test_match_network_narrowest_wins_then_lowest_id():
    networks = [
        {"id": 7, "cidr": "10.0.0.0/8"},
        {"id": 5, "cidr": "10.20.0.0/16"},
        {"id": 3, "cidr": "10.20.0.0/16"},
        {"id": 9, "cidr": "10.20.1.5/32"},
        {"id": 2, "cidr": "fd00::/64"},
        {"id": 1, "cidr": "not-a-network"},
        {"id": 4, "cidr": ""},
    ]
    assert radio_link.match_network("10.20.9.9", networks)["id"] == 3
    assert radio_link.match_network("10.20.1.5", networks)["id"] == 9
    assert radio_link.match_network("10.99.0.1", networks)["id"] == 7
    assert radio_link.match_network("::ffff:10.20.9.9", networks)["id"] == 3  # IPv4-mapped
    assert radio_link.match_network("fd00::1", networks)["id"] == 2
    assert radio_link.match_network("fe80::1%eth0", networks) is None
    assert radio_link.match_network("192.0.2.1", networks) is None
    assert radio_link.match_network(None, networks) is None
    assert radio_link.match_network("garbage", networks) is None
    assert radio_link.match_network("10.20.9.9", []) is None
    # Objects with .id / .cidr (RadioNetwork rows) work the same, and the same object comes back
    rows = [SimpleNamespace(id=1, cidr="10.0.0.0/8"), SimpleNamespace(id=2, cidr="10.20.0.0/16")]
    assert radio_link.match_network("10.20.0.1", rows) is rows[1]


def test_connection_facts_columns():
    networks = [{"id": 4, "cidr": "10.20.0.0/16"}]
    assert radio_link.connection_facts(False, False, "10.20.0.9", networks) == {
        "connection_transport": "tcp",
        "relayed_by": None,
        "radio_network": "10.20.0.0/16",
        "radio_network_id": 4,
    }
    facts = radio_link.connection_facts(True, False, "192.0.2.1", networks)
    assert facts["radio_network"] is None and facts["radio_network_id"] is None


def test_radio_networks_setting_is_gone():
    from raven.defaultconfig import DefaultConfig

    assert not hasattr(radio_link, "parse_networks")
    assert not hasattr(DefaultConfig, "RAVEN_RADIO_NETWORKS")


# ---------------------------------------------------------------- bridged radios


def test_meshtastic_and_dmr_nodes_are_via_radio():
    row = SimpleNamespace(
        federated_from=None, platform="Meshtastic", relayed_by="GW", radio_network=None, connection_transport="tcp"
    )
    assert radio_link.via_radio(row, {}) == {"reason": "meshtastic", "detail": None}
    row.platform = "DMRCOT"
    assert radio_link.via_radio(row, {}) == {"reason": "dmr", "detail": None}


# ---------------------------------------------------------------- migration


def _migration():
    path = os.path.join(os.path.dirname(radio_link.__file__), "migrations", "versions", "c3a8f1d6e2b9_eud_radio_link.py")
    spec = importlib.util.spec_from_file_location("radio_link_migration", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_migration_is_the_single_head():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    config = Config()
    config.set_main_option("script_location", os.path.join(os.path.dirname(radio_link.__file__), "migrations"))
    # radio_networks (e7c1a9d35b42) comes next; one head
    script = ScriptDirectory.from_config(config)
    assert len(script.get_heads()) == 1
    assert script.get_revision("e7c1a9d35b42").down_revision == "c3a8f1d6e2b9"
    migration = _migration()
    assert migration.revision == "c3a8f1d6e2b9" and migration.down_revision == "c5f1a7d93e20"


def test_migration_up_and_down(tmp_path):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    migration = _migration()
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    try:
        with engine.begin() as conn:
            conn.execute(sa.text("CREATE TABLE euds (id INTEGER PRIMARY KEY, uid VARCHAR(255) NOT NULL)"))
            conn.execute(sa.text("INSERT INTO euds (uid) VALUES ('ANDROID-1')"))
            with Operations.context(MigrationContext.configure(conn)):
                migration.upgrade()
        columns = {c["name"] for c in sa.inspect(engine).get_columns("euds")}
        assert {"connection_transport", "radio_network", "relayed_by"} <= columns
        with engine.begin() as conn:
            with Operations.context(MigrationContext.configure(conn)):
                migration.downgrade()
        columns = {c["name"] for c in sa.inspect(engine).get_columns("euds")}
        assert columns == {"id", "uid"}
        # downgrading again, or upgrading twice, is harmless
        with engine.begin() as conn:
            with Operations.context(MigrationContext.configure(conn)):
                migration.downgrade()
                migration.upgrade()
                migration.upgrade()
        columns = {c["name"] for c in sa.inspect(engine).get_columns("euds")}
        assert {"connection_transport", "radio_network", "relayed_by"} <= columns
        with engine.begin() as conn:
            with Operations.context(MigrationContext.configure(conn)):
                migration.downgrade()
        with engine.connect() as conn:
            assert conn.execute(sa.text("SELECT uid FROM euds")).scalar_one() == "ANDROID-1"
    finally:
        engine.dispose()
