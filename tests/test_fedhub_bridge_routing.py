"""Per-user Federation Hub routing in the bridge (raven/fedhub_routing.py).

Users routing is the only way to federate, and every path fails closed.
Out: only a routed user's events are sent, once each, carrying one route token per partner
the user is routed to (after its group name), so the hub's "allowed [token]" share filter lets
it through to just those partners. Everything else is dropped.
In: an event from a partner with routed users goes to that partner's route group only, and
its direct messages only reach routed users. Events from partners without routed users, or
that can't be put down to a partner, are dropped.
"""

import logging
import queue
import threading
import uuid

import pytest

from raven.controllers import federation_hub_daemon as fhd
from raven.fedhub_routing import ROUTED_MARKER, route_token
from raven.proto.federation import fig_pb2

UID = "ANDROID-routed-1"
OTHER_UID = "ANDROID-unrouted-2"
T = "2026-11-11T07:53:00.950Z"
T_LATER = "2026-11-11T07:56:00.950Z"
SA = (
    '<event version="2.0" uid="{uid}" type="a-f-G-U-C" how="m-g" time="{t}" start="{t}" stale="{t}">'
    '<point lat="-33.9" lon="150.9" hae="0" ce="9999999.0" le="9999999.0"/>'
    '<detail><takv platform="ATAK-CIV" version="5.4"/><contact callsign="ALPHA"/></detail></event>'
)

OWN_HUB = "ownhub"
PARTNER_A = "ca-uid-a"
PARTNER_B = "ca-uid-b"
SERVER_A = "server-a-ABCDEFGH"
SERVER_B = "server-b-IJKLMNOP"
# The account the sending devices belong to (what cot_parser puts in "user_id")
OWNER = 7


def _bridge(monkeypatch, routes=None, local_groups=("Fed", "Cyan"), by_server=None, owners=None):
    """A FigFederateClient with no hub, broker or database. ``routes`` is {eud uid: [partner
    id, ...]}, ``owners`` {eud uid: user id} (default OWNER); what it would publish to
    cot_parser lands in .published, DMs in .dms."""
    bridge = object.__new__(fhd.FigFederateClient)
    bridge.self_uid = "raven-federate"
    bridge.federate_user_id = 1
    bridge._cfg = {}
    bridge._injected = fhd._RoundTripLog()
    bridge._sent = fhd._RoundTripLog()
    bridge._recently_sent_dms = {}
    bridge._recently_sent_dms_lock = threading.Lock()
    bridge._known_remote_members = {}
    bridge._known_remote_members_lock = threading.Lock()
    bridge._outbound_queue = queue.Queue()
    bridge.published = []
    bridge.queries = []
    routes = {} if routes is None else routes

    owners = {} if owners is None else owners

    def query(uid, user_id):
        bridge.queries.append(uid)
        if owners.get(uid, OWNER) != user_id:
            return []
        return list(routes.get(uid, []))

    monkeypatch.setattr(bridge, "_query_routed_partner_ids", query, raising=False)
    monkeypatch.setattr(bridge, "_local_group_names", lambda: set(local_groups), raising=False)
    monkeypatch.setattr(
        bridge, "_fetch_partner_ids_by_server",
        lambda: (OWN_HUB, dict(by_server or {SERVER_A: PARTNER_A, SERVER_B: PARTNER_B})), raising=False,
    )
    monkeypatch.setattr(
        bridge, "_query_recipient_routed",
        lambda partner, key: ("uid-of-" + key) if partner in routes.get(key, []) else None, raising=False,
    )
    monkeypatch.setattr(bridge, "_ensure_federated_eud", lambda *a, **k: None, raising=False)
    monkeypatch.setattr(bridge, "_known_creator_uid", lambda geo: None, raising=False)
    monkeypatch.setattr(
        bridge, "_publish_to_cot_parser", lambda message, channel: bridge.published.append(message), raising=False
    )

    class Context:
        class app:
            config = {"RAVEN_NODE_ID": "node"}

    bridge.context = Context()
    return bridge


def _sent_groups(bridge):
    return [list(e.federateGroups) for e in bridge._outbound_queue.queue]


def _sa(uid=UID, t=T, user_id=OWNER):
    message = {"uid": uid, "cot": SA.format(uid=uid, t=t)}
    if user_id is not None:
        message["user_id"] = user_id
    return message


def _dm_out(uid=UID, user_id=OWNER):
    return {"uid": uid, "cot": "<event/>", "user_id": user_id}


# --- outbound ---------------------------------------------------------------------------


def test_routed_users_events_carry_a_token_per_partner_after_the_group(monkeypatch):
    bridge = _bridge(monkeypatch, routes={UID: [PARTNER_A, PARTNER_B]})
    bridge._on_outbound_message(_sa(), "Cyan")
    assert _sent_groups(bridge) == [["Cyan", route_token(PARTNER_A), route_token(PARTNER_B), ROUTED_MARKER]]


def test_unrouted_users_events_are_not_sent(monkeypatch):
    bridge = _bridge(monkeypatch, routes={UID: [PARTNER_A]})
    for group in ("Cyan", "Fed", "__ANON__"):
        bridge._on_outbound_message(_sa(OTHER_UID), group)
    assert _sent_groups(bridge) == []


def test_node_and_unknown_senders_are_not_sent(monkeypatch):
    bridge = _bridge(monkeypatch, routes={UID: [PARTNER_A]})
    bridge._on_outbound_message(_sa("raven-federate"), "Cyan")
    bridge._on_outbound_message({"cot": SA.format(uid=UID, t=T)}, "Cyan")
    bridge._on_outbound_message(_sa("web-user-without-a-device"), "Cyan")
    assert _sent_groups(bridge) == []


def test_only_the_first_copy_of_an_event_is_sent(monkeypatch):
    # cot_parser publishes one copy per group; the hub strips a routed partner's copies down
    # to [token], so every copy would hand it the same event again
    bridge = _bridge(monkeypatch, routes={UID: [PARTNER_A]})
    for group in ("Fed", "Cyan", "__ANON__"):
        bridge._on_outbound_message(_sa(), group)
    bridge._on_outbound_message(_sa(t=T_LATER), "Cyan")
    token = route_token(PARTNER_A)
    assert _sent_groups(bridge) == [["Fed", token, ROUTED_MARKER], ["Cyan", token, ROUTED_MARKER]]


def test_route_group_traffic_is_not_sent_back_to_the_hub(monkeypatch):
    bridge = _bridge(monkeypatch, routes={UID: [PARTNER_A]})
    bridge._on_outbound_message(_sa(), route_token(PARTNER_A))
    assert _sent_groups(bridge) == []


def test_routes_are_cached_per_uid(monkeypatch):
    bridge = _bridge(monkeypatch, routes={UID: [PARTNER_A]})
    bridge._on_outbound_message(_sa(), "Fed")
    bridge._on_outbound_message(_sa(t=T_LATER), "Fed")
    assert bridge.queries == [UID]

    clock = [fhd.time.monotonic() + fhd._ROUTES_CACHE_SECONDS + 1]
    monkeypatch.setattr(fhd.time, "monotonic", lambda: clock[0])
    assert bridge._route_tokens(UID, OWNER) == [route_token(PARTNER_A)]
    assert bridge.queries == [UID, UID]


def test_a_failed_route_lookup_sends_nothing(monkeypatch, caplog):
    bridge = _bridge(monkeypatch)

    def broken(uid, user_id):
        raise RuntimeError("database down")

    monkeypatch.setattr(bridge, "_query_routed_partner_ids", broken)
    with caplog.at_level(logging.ERROR):
        bridge._on_outbound_message(_sa(), "Fed")
        bridge._on_outbound_message(_sa(OTHER_UID), "Fed")
        bridge._on_dm_message(_dm_out(), "BRAVO")
    assert _sent_groups(bridge) == []
    # Logged once, not once per event
    assert sum("couldn't read the user routes" in r.getMessage() for r in caplog.records) == 1


def test_a_failed_route_lookup_keeps_the_last_good_routes_for_a_minute_only(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(fhd.time, "monotonic", lambda: clock[0])
    bridge = _bridge(monkeypatch, routes={UID: [PARTNER_A]})
    assert bridge._route_tokens(UID, OWNER) == [route_token(PARTNER_A)]

    def broken(uid, user_id):
        raise RuntimeError("database down")

    monkeypatch.setattr(bridge, "_query_routed_partner_ids", broken)
    clock[0] += fhd._ROUTES_CACHE_SECONDS + 1
    assert bridge._route_tokens(UID, OWNER) == [route_token(PARTNER_A)]
    # Still failing: the answer isn't made fresher by being served again ...
    clock[0] += fhd._ROUTING_STALE_SECONDS - fhd._ROUTES_CACHE_SECONDS - 5
    assert bridge._route_tokens(UID, OWNER) == [route_token(PARTNER_A)]
    # ... so a minute after the last good read nothing is sent
    clock[0] += 5
    assert bridge._route_tokens(UID, OWNER) == []
    bridge._on_outbound_message(_sa(), "Fed")
    assert _sent_groups(bridge) == []


def test_events_without_the_owning_account_are_not_sent(monkeypatch):
    # A plain-TCP client (no account) or a relay/another user presenting the routed user's
    # device uid: cot_parser publishes it without that user's id, so it isn't federated
    bridge = _bridge(monkeypatch, routes={UID: [PARTNER_A]})
    bridge._on_outbound_message(_sa(user_id=None), "Fed")
    bridge._on_outbound_message(_sa(user_id=99, t=T_LATER), "Fed")
    bridge._on_outbound_message(_sa(user_id=True, t="2026-11-11T07:57:00.950Z"), "Fed")
    bridge._on_dm_message(_dm_out(user_id=None), "BRAVO")
    bridge._on_dm_message(_dm_out(user_id=99), "BRAVO")
    assert _sent_groups(bridge) == []
    bridge._on_dm_message(_dm_out(), "BRAVO")
    assert _sent_groups(bridge) == [[route_token(PARTNER_A), ROUTED_MARKER]]


def test_direct_messages_carry_only_the_senders_tokens(monkeypatch):
    bridge = _bridge(monkeypatch, routes={UID: [PARTNER_A]})
    bridge._on_dm_message(_dm_out(), "BRAVO")
    bridge._on_dm_message(_dm_out(OTHER_UID), "BRAVO")
    assert _sent_groups(bridge) == [[route_token(PARTNER_A), ROUTED_MARKER]]
    # The unrouted sender's message isn't remembered as sent (no echo to wait for)
    assert OTHER_UID not in bridge._recently_sent_dms


# --- inbound ----------------------------------------------------------------------------


def _inbound(groups, provenance=(SERVER_A,), uid="REMOTE-1", other="", t=1):
    event = fig_pb2.FederatedEvent(
        event=fig_pb2.GeoEvent(uid=uid, type="a-f-G-U-C", sendTime=t, other=other),
        federateGroups=list(groups),
    )
    for server_id in provenance:
        event.federateProvenance.add(federationServerId=server_id)
    return event


def _published(bridge):
    import json

    return [json.loads(m) for m in bridge.published]


def test_inbound_with_no_routes_here_is_dropped(monkeypatch):
    # Nothing routed on this server: every partner shares nothing with it, whatever it names
    bridge = _bridge(monkeypatch)
    bridge._handle_federated_event(_inbound([route_token("someone")]), None)
    bridge._handle_federated_event(_inbound(["Fed", "Cyan"], t=2), None)
    assert bridge.published == []
    assert bridge._known_remote_members == {}


def test_inbound_from_a_routed_partner_goes_to_its_route_group_only(monkeypatch):
    token = route_token(PARTNER_A)
    bridge = _bridge(monkeypatch, local_groups=("Fed", "Cyan", token))
    bridge._handle_federated_event(_inbound(["Cyan", "Fed"], provenance=(SERVER_A, OWN_HUB + "-XYZ")), None)
    [message] = _published(bridge)
    assert message["target_groups"] == [token] and message["target_groups_rejected"] is False
    assert message["route_group"] == token


def test_inbound_naming_local_only_groups_still_goes_to_the_route_group_only(monkeypatch):
    token = route_token(PARTNER_A)
    bridge = _bridge(monkeypatch, local_groups=("Fed", "Link: alice and bob", token))
    bridge._handle_federated_event(_inbound(["Link: alice and bob", "__ANON__", token]), None)
    [message] = _published(bridge)
    assert message["target_groups"] == [token]


def test_inbound_from_a_partner_without_routes_is_dropped(monkeypatch):
    bridge = _bridge(monkeypatch, local_groups=("Fed", "Cyan", route_token(PARTNER_A)))
    ensured = []
    monkeypatch.setattr(bridge, "_ensure_federated_eud", lambda *a, **k: ensured.append(a))
    bridge._handle_federated_event(_inbound(["Cyan"], provenance=(SERVER_B,)), None)
    assert bridge.published == [] and ensured == []
    assert bridge._known_remote_members == {}


def test_partner_recognised_after_it_reconnects(monkeypatch):
    # A reconnecting server keeps its id and picks a new random suffix: an id the cached
    # answer doesn't know makes the bridge ask the hub again, which lists the new one
    token = route_token(PARTNER_A)
    hub = {SERVER_A: PARTNER_A, SERVER_B: PARTNER_B}
    bridge = _bridge(monkeypatch, local_groups=("Fed", token))
    monkeypatch.setattr(bridge, "_fetch_partner_ids_by_server", lambda: (OWN_HUB, dict(hub)))
    clock = [1000.0]
    monkeypatch.setattr(fhd.time, "monotonic", lambda: clock[0])
    bridge._handle_federated_event(_inbound(["Fed"], provenance=(SERVER_A,)), None)
    hub["server-a-NEWSUFFX"] = PARTNER_A
    clock[0] += fhd._PARTNER_IDS_MIN_REFRESH_SECONDS + 1
    bridge._handle_federated_event(_inbound(["Fed"], provenance=("server-a-NEWSUFFX",), t=2), None)
    assert [m["target_groups"] for m in _published(bridge)] == [[token], [token]]


def test_same_base_id_the_hub_doesnt_list_is_not_that_partner(monkeypatch):
    # No matching on the server_base: a made-up "<A's base>-<anything>" isn't partner A
    token = route_token(PARTNER_A)
    bridge = _bridge(monkeypatch, local_groups=("Fed", token))
    bridge._handle_federated_event(_inbound(["Fed"], provenance=("server-a-FORGEDXX",)), None)
    assert bridge.published == []


def test_unknown_ids_ask_the_hub_at_most_every_few_seconds(monkeypatch):
    token = route_token(PARTNER_A)
    calls = []
    bridge = _bridge(monkeypatch, local_groups=("Fed", token))
    monkeypatch.setattr(
        bridge, "_fetch_partner_ids_by_server", lambda: calls.append(1) or (OWN_HUB, {SERVER_A: PARTNER_A})
    )
    clock = [1000.0]
    monkeypatch.setattr(fhd.time, "monotonic", lambda: clock[0])
    for t in range(1, 30):
        bridge._handle_federated_event(_inbound(["Fed"], provenance=(f"made-up-{t:08d}",), t=t), None)
        clock[0] += 0.1
    assert len(calls) == 1
    clock[0] += fhd._PARTNER_IDS_MIN_REFRESH_SECONDS
    bridge._handle_federated_event(_inbound(["Fed"], provenance=("made-up-again",), t=99), None)
    assert len(calls) == 2 and bridge.published == []


def test_provenance_naming_two_partners_is_dropped(monkeypatch, caplog):
    # Partner B can't borrow routed partner A's id to reach A's routed users: when the
    # provenance names more than one partner nobody gets the event, whoever has routes
    token_a, token_b = route_token(PARTNER_A), route_token(PARTNER_B)
    bridge = _bridge(monkeypatch, local_groups=("Fed", token_a))
    with caplog.at_level(logging.WARNING):
        bridge._handle_federated_event(_inbound(["Fed"], provenance=(SERVER_B, SERVER_A)), None)
        bridge._handle_federated_event(_dm("ALPHA", provenance=(SERVER_A, SERVER_B)), Channel())
    assert bridge.published == []
    assert any("names several partners" in r.getMessage() for r in caplog.records)
    # Both routed: still dropped
    bridge = _bridge(monkeypatch, local_groups=("Fed", token_a, token_b))
    bridge._handle_federated_event(_inbound(["Fed"], provenance=(SERVER_A, SERVER_B), t=3), None)
    assert bridge.published == []


def test_unattributable_inbound_is_dropped_and_logged_once(monkeypatch, caplog):
    bridge = _bridge(monkeypatch, local_groups=("Fed", route_token(PARTNER_A)))
    with caplog.at_level(logging.WARNING):
        bridge._handle_federated_event(_inbound(["Fed"], provenance=("stranger-QQQQQQQQ",), t=1), None)
        bridge._handle_federated_event(_inbound(["Fed"], provenance=("stranger-QQQQQQQQ",), t=2), None)
        bridge._handle_federated_event(_inbound(["Fed"], provenance=(), t=3), None)
    assert bridge.published == []
    assert sum("can't tell which partner" in r.getMessage() for r in caplog.records) == 2


def test_hub_is_not_asked_when_nothing_is_routed(monkeypatch):
    bridge = _bridge(monkeypatch)

    def no_hub():
        raise AssertionError("asked the hub")

    monkeypatch.setattr(bridge, "_fetch_partner_ids_by_server", no_hub)
    bridge._handle_federated_event(_inbound(["Fed"]), None)
    assert bridge.published == []


def test_hub_down_means_dropped(monkeypatch):
    bridge = _bridge(monkeypatch, local_groups=("Fed", route_token(PARTNER_A)))

    def down():
        raise ConnectionError("hub down")

    monkeypatch.setattr(bridge, "_fetch_partner_ids_by_server", down)
    bridge._handle_federated_event(_inbound(["Fed"]), None)
    assert bridge.published == []


def test_local_groups_unreadable_means_dropped(monkeypatch):
    bridge = _bridge(monkeypatch)
    monkeypatch.setattr(bridge, "_local_group_names", lambda: None)
    bridge._handle_federated_event(_inbound(["Fed"]), None)
    assert bridge.published == []


def test_local_groups_last_good_answer_is_used_for_a_minute_only(monkeypatch):
    token = route_token(PARTNER_A)
    names = {"Fed", token}
    state = {"broken": False}

    class FakeSession:
        def execute(self, statement):
            if state["broken"]:
                raise RuntimeError("database down")

            class Result:
                def scalars(self_inner):
                    class All:
                        def all(self_all):
                            return list(names)

                    return All()

            return Result()

        def rollback(self):
            pass

    class FakeDb:
        session = FakeSession()

        @staticmethod
        def select(*a):
            return None

    monkeypatch.setattr(fhd, "db", FakeDb)
    bridge = _bridge(monkeypatch)
    monkeypatch.delattr(bridge, "_local_group_names")
    bridge._local_groups, bridge._local_groups_at = None, 0.0

    class Ctx:
        app = type("app", (), {"config": {"RAVEN_NODE_ID": "node"}})

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    bridge.context = Ctx()
    clock = [1000.0]
    monkeypatch.setattr(fhd.time, "monotonic", lambda: clock[0])
    assert bridge._local_group_names() == names
    state["broken"] = True
    clock[0] += fhd._LOCAL_GROUPS_CACHE_SECONDS + 1
    assert bridge._local_group_names() == names
    assert bridge._local_groups_at == 1000.0  # never refreshed on a failure
    clock[0] = 1000.0 + fhd._ROUTING_STALE_SECONDS
    assert bridge._local_group_names() is None
    bridge._handle_federated_event(_inbound(["Fed"]), None)
    assert bridge.published == []


class Channel:
    def __init__(self):
        self.published = []

    def basic_publish(self, exchange, routing_key, body):
        self.published.append((exchange, routing_key))


def _dm(to, provenance=(SERVER_A,)):
    return _inbound(["Fed"], provenance=provenance, other=fhd._DM_MARKER + to + "\x00<event/>")


def test_dm_from_a_routed_partner_reaches_only_routed_users(monkeypatch):
    bridge = _bridge(monkeypatch, routes={"ALPHA": [PARTNER_A]}, local_groups=("Fed", route_token(PARTNER_A)))
    channel = Channel()
    bridge._handle_federated_event(_dm("ALPHA"), channel)
    bridge._handle_federated_event(_dm("BRAVO"), channel)
    # To the checked device's uid, not the callsign another device may share
    assert channel.published == [("dms", "uid-of-ALPHA")]


def test_dm_from_a_partner_without_routes_is_dropped(monkeypatch):
    bridge = _bridge(monkeypatch, routes={"BRAVO": [PARTNER_A]}, local_groups=("Fed", route_token(PARTNER_A)))
    channel = Channel()
    bridge._handle_federated_event(_dm("BRAVO", provenance=(SERVER_B,)), channel)
    bridge._handle_federated_event(_dm("BRAVO", provenance=("stranger-QQQQQQQQ",)), channel)
    assert channel.published == []


def test_dm_with_no_routes_here_is_dropped(monkeypatch):
    bridge = _bridge(monkeypatch)
    channel = Channel()
    bridge._handle_federated_event(_dm("BRAVO"), channel)
    # Called without the event it came in (no provenance to check): dropped too
    bridge._handle_federated_dm(_dm("BRAVO").event, channel)
    assert channel.published == []


def test_dm_held_back_when_routes_cant_be_read(monkeypatch):
    bridge = _bridge(monkeypatch, local_groups=("Fed", route_token(PARTNER_A)))

    def broken(partner, key):
        raise RuntimeError("database down")

    monkeypatch.setattr(bridge, "_query_recipient_routed", broken)
    channel = Channel()
    bridge._handle_federated_event(_dm("ALPHA"), channel)
    assert channel.published == []


# --- the SQL lookups, against a real database -----------------------------------------


@pytest.fixture
def routed_db(app):
    from raven.extensions import db
    from raven.models.EUD import EUD
    from raven.models.FederationUserRoute import FederationUserRoute
    from raven.models.user import User

    with app.app_context():
        user = User(username="alpha", email="alpha@example.com", active=True, fs_uniquifier=uuid.uuid4().hex)
        db.session.add(user)
        db.session.flush()
        db.session.add(EUD(uid=UID, callsign="ALPHA", user_id=user.id))
        db.session.add_all([
            FederationUserRoute(user_id=user.id, partner_id=PARTNER_B),
            FederationUserRoute(user_id=user.id, partner_id=PARTNER_A),
        ])
        db.session.commit()
        owner_id = user.id
    bridge = object.__new__(fhd.FigFederateClient)
    bridge.context = app.app_context()
    bridge.owner_id = owner_id
    return bridge


def test_routed_partner_ids_from_the_database(routed_db):
    owner = routed_db.owner_id
    assert routed_db._query_routed_partner_ids(UID, owner) == [PARTNER_A, PARTNER_B]
    assert routed_db._query_routed_partner_ids("nobody", owner) == []
    # Only as the account that owns the device
    assert routed_db._query_routed_partner_ids(UID, owner + 1000) == []


def test_recipient_routed_by_uid_or_callsign(routed_db):
    assert routed_db._query_recipient_routed(PARTNER_A, UID) == UID
    assert routed_db._query_recipient_routed(PARTNER_A, "ALPHA") == UID
    assert routed_db._query_recipient_routed("other", "ALPHA") is None
    assert routed_db._query_recipient_routed(PARTNER_A, "BRAVO") is None


# --- which partner a provenance id belongs to, from the hub's live state ---------------


def test_partner_ids_by_server_from_the_hub(monkeypatch):
    from tests import test_fedhub_names as names_test

    bridge = object.__new__(fhd.FigFederateClient)
    bridge._cfg = {}
    monkeypatch.setattr(fhd.fedhub_names, "request_fn", lambda cfg: names_test.FakeHub())
    own_hub_id, by_server = bridge._fetch_partner_ids_by_server()
    # Keyed to the partner id routes are stored under (its CA uid), not its name
    assert own_hub_id == names_test.OWN_HUB
    assert by_server == {names_test.PARTNER_FULL: names_test.VPN_CA}

    event = _inbound(["Fed"], provenance=(names_test.OWN_FULL, names_test.PARTNER_FULL))
    assert bridge._source_partner(event) == names_test.VPN_CA
    assert bridge._source_partner(_inbound(["Fed"], provenance=(names_test.OWN_FULL,))) is None


def test_inbound_from_a_routed_partner_names_its_route_group_for_cot_parser(monkeypatch):
    # cot_parser delivers a <dest> addressed event (a TAK Server's direct chat) by itself,
    # skipping target_groups: route_group tells it to keep to that group's members
    token = route_token(PARTNER_A)
    bridge = _bridge(monkeypatch, local_groups=("Fed", token))
    bridge._handle_federated_event(_inbound(["Fed"], provenance=(SERVER_A,)), None)
    bridge._handle_federated_event(_inbound(["Fed"], provenance=(SERVER_B,), t=2), None)
    [routed] = _published(bridge)
    assert routed["route_group"] == token and routed["federated_from"]
