"""Delivery side of Federation Hub "Users routing" (raven/fedhub_routing.py).

* A route group membership (receive-only, one per partner a user is routed to) is not a group
  of the user's own: a user in nothing else keeps reading __ANON__ (EudHandler's bindings,
  cot_parser's disconnect notice, offline team chat, the Marti active-groups toggle).
* An event from a partner with routed users carries ``route_group`` (set by the bridge): a
  <dest> addressed event (a TAK Server partner's direct chat) only reaches recipients in that
  group, live (cot_parser.route_cot) and offline (offline_chat.queue_offline_chat).
"""

import datetime
import json

import pytest
from bs4 import BeautifulSoup

# Imported at collection time, as the service imports it (see test_cot_parser_disconnect.py)
from raven.cot_parser.cot_parser import CoTController, _route_group_of
from raven import offline_chat
from raven.extensions import db, logger
from raven.fedhub_routing import route_token
from raven.models.EUD import EUD
from raven.models.Group import Group
from raven.models.GroupUser import GroupUser
from raven.models.OfflineChatMessage import OfflineChatMessage
from raven.models.user import User

TOKEN = route_token("partner-a")
OTHER_TOKEN = route_token("partner-b")
SENDER = "TAK-REMOTE-1"


def _user(name):
    user = User(username=name, email=f"{name}@example.com", password="x", active=True)
    user.fs_uniquifier = name
    db.session.add(user)
    db.session.flush()
    return user


def _group(name):
    group = Group()
    group.name = name
    group.type = "SYSTEM"
    db.session.add(group)
    db.session.flush()
    return group


def _member(user, group, direction="OUT", enabled=True):
    db.session.add(GroupUser(user_id=user.id, group_id=group.id, direction=direction, enabled=enabled))


@pytest.fixture
def people(app):
    """routed: in TOKEN's route group only. cyan: in Cyan and TOKEN. plain: in Cyan only.
    other: in the other partner's route group. Each has one device named after it."""
    with app.app_context():
        route, other_route, cyan = _group(TOKEN), _group(OTHER_TOKEN), _group("Cyan")
        ids = {}
        for name, groups in (
            ("routed", [route]),
            ("cyan", [cyan, route]),
            ("plain", [cyan]),
            ("other", [other_route]),
        ):
            user = _user(name)
            for group in groups:
                _member(user, group)
            if groups == [cyan]:
                _member(user, cyan, "IN")
            db.session.add(EUD(uid=f"uid-{name}", callsign=name.upper(), user_id=user.id, last_status="Disconnected"))
            ids[name] = user.id
        db.session.commit()
    return ids


class _Channel:
    is_open = True
    is_closing = False

    def __init__(self):
        self.published = []

    def basic_publish(self, exchange, routing_key, body, properties=None):
        self.published.append((exchange, routing_key))


def _controller(app):
    c = CoTController(app.app_context(), logger, db, None)
    c.rabbit_channel = _Channel()
    c.rabbit_connection = None
    return c


def _chat(dests, by="callsign", chatroom="ROUTED"):
    t = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    marti = "".join(f'<dest {by}="{d}"/>' for d in dests)
    xml = (
        f'<event version="2.0" uid="GeoChat.{SENDER}.x.m-1" type="b-t-f" how="h-g-i-g-o" '
        f'time="{t}" start="{t}" stale="{t}"><point lat="0" lon="0" hae="0" ce="9" le="9"/>'
        f'<detail><__chat chatroom="{chatroom}" id="x" senderCallsign="REMOTE"/>'
        f'<remarks source="x" time="{t}">hi</remarks><marti>{marti}</marti></detail></event>'
    )
    return BeautifulSoup(xml, "xml").find("event")


# --- a: direct messages from a routed partner -----------------------------------------------


def test_dest_from_a_routed_partner_reaches_only_its_routed_users(app, people):
    c = _controller(app)
    event = _chat(["ROUTED", "CYAN", "PLAIN", "OTHER", "NOBODY"])
    c.route_cot(event, SENDER, 1, [TOKEN], False, route_group=TOKEN)
    # Delivered to each checked device's own uid key: a callsign's queue may be shared by
    # other connected devices using the same callsign (not checked, not routed)
    assert c.rabbit_channel.published == [("dms", "uid-routed"), ("dms", "uid-cyan")]


def test_dest_by_uid_from_a_routed_partner(app, people):
    c = _controller(app)
    c.route_cot(_chat(["uid-routed", "uid-plain"], by="uid"), SENDER, 1, [TOKEN], False, route_group=TOKEN)
    assert c.rabbit_channel.published == [("dms", "uid-routed")]


def test_disabled_route_membership_gets_nothing(app, people):
    with app.app_context():
        db.session.query(GroupUser).filter_by(user_id=people["routed"]).update({"enabled": False})
        db.session.commit()
    c = _controller(app)
    c.route_cot(_chat(["ROUTED"]), SENDER, 1, [TOKEN], False, route_group=TOKEN)
    assert c.rabbit_channel.published == []


def test_dest_without_a_route_group_is_unchanged(app, people):
    c = _controller(app)
    c.route_cot(_chat(["ROUTED", "PLAIN", "NOBODY"]), SENDER, 1, ["Fed"], False)
    assert c.rabbit_channel.published == [("dms", "ROUTED"), ("dms", "PLAIN"), ("dms", "NOBODY")]


def test_route_group_only_taken_from_federated_events():
    assert _route_group_of({"federated_from": "p", "route_group": TOKEN}) == TOKEN
    assert _route_group_of({"route_group": TOKEN}) is None
    assert _route_group_of({"federated_from": "p", "route_group": "Cyan"}) is None
    assert _route_group_of({"federated_from": "p"}) is None


def test_offline_dest_from_a_routed_partner_queued_only_for_routed_users(app, people):
    with app.app_context():
        event = _chat(["ROUTED", "CYAN", "PLAIN", "OTHER"])
        offline_chat.queue_offline_chat(db.session, event, SENDER, 1, target_groups=[TOKEN], route_group=TOKEN)
        queued = sorted(r.recipient_uid for r in db.session.query(OfflineChatMessage))
    assert queued == ["uid-cyan", "uid-routed"]


def test_cot_parser_passes_the_route_group_to_offline_chat(app, people, monkeypatch):
    c = _controller(app)
    seen = {}

    def fake(session, event, uid, user_id=None, now=None, target_groups=None, route_group=None, federated=False):
        seen.update(target_groups=target_groups, route_group=route_group, federated=federated)

    monkeypatch.setattr(offline_chat, "queue_offline_chat", fake)
    # Whatever groups it names, a routed event reads its route group only
    c.queue_offline_chat(_chat(["ROUTED"]), SENDER, 1, ["Cyan"], False, route_group=TOKEN)
    assert seen == {"target_groups": [TOKEN], "route_group": TOKEN, "federated": True}


# --- a federated event without a route group reaches nobody -----------------------------------


def _server_account(app):
    """The Federation Hub account inbound CoT is attributed to, in Cyan (IN) like the old
    "Fed group" bootstrap membership, to show it's never used as a fallback."""
    with app.app_context():
        server = _user(app.config["RAVEN_FEDHUB_FEDERATE_USERNAME"])
        cyan = db.session.query(Group).filter_by(name="Cyan").one()
        _member(server, cyan, "IN")
        db.session.commit()
        return server.id


def _team_chat():
    return _chat([], chatroom="Cyan")


def test_federated_event_without_a_route_group_is_not_routed(app, people):
    server_id = _server_account(app)
    c = _controller(app)
    # Attributed to the Federation Hub account: no fallback to its groups or __ANON__
    c.route_cot(_team_chat(), SENDER, server_id, [], False)
    c.route_cot(_team_chat(), SENDER, server_id, None, False)
    c.route_cot(_team_chat(), SENDER, server_id, ["Cyan"], False)
    c.route_cot(_chat(["PLAIN"]), SENDER, server_id, None, False)
    # Flagged federated, any account (or none)
    c.route_cot(_team_chat(), SENDER, None, ["Cyan"], False, federated=True)
    c.route_cot(_chat(["PLAIN"]), SENDER, people["plain"], None, False, federated=True)
    assert c.rabbit_channel.published == []


def test_federated_event_with_a_route_group_goes_only_there(app, people):
    server_id = _server_account(app)
    c = _controller(app)
    c.route_cot(_team_chat(), SENDER, server_id, ["Cyan", "__ANON__"], False, route_group=TOKEN)
    c.route_cot(_team_chat(), SENDER, server_id, [], True, route_group=TOKEN)
    assert c.rabbit_channel.published == [("groups", f"{TOKEN}.OUT"), ("groups", f"{TOKEN}.OUT")]


def test_federated_chat_without_a_route_group_is_not_queued_offline(app, people):
    server_id = _server_account(app)
    c = _controller(app)
    c.queue_offline_chat(_chat(["PLAIN", "ROUTED"]), SENDER, server_id, None, False)
    c.queue_offline_chat(_team_chat(), SENDER, server_id, ["Cyan"], False)
    c.queue_offline_chat(_chat(["PLAIN"]), SENDER, None, None, False, federated=True)
    with app.app_context():
        assert offline_chat.queue_offline_chat(db.session, _chat(["PLAIN"]), SENDER, None, federated=True) == 0
        assert db.session.query(OfflineChatMessage).count() == 0


def _body(**extra):
    import json

    body = {"uid": SENDER, "cot": str(_team_chat()), "user_id": None, "target_groups": ["Cyan"]}
    body.update(extra)
    return json.dumps(body).encode()


class _Delivery:
    delivery_tag = 1


class _AckChannel:
    def __init__(self):
        self.acked, self.nacked = [], []

    def basic_ack(self, delivery_tag):
        self.acked.append(delivery_tag)

    def basic_nack(self, delivery_tag, requeue=False):
        self.nacked.append(delivery_tag)


def test_cot_parser_drops_a_federated_event_without_a_route_group_before_storing_it(app, people, monkeypatch):
    server_id = _server_account(app)
    c = _controller(app)
    stored = []
    monkeypatch.setattr(c, "insert_cot", lambda *a: stored.append(a) or None)
    for body in (
        _body(federated_from="partner-server"),
        _body(federated_from="partner-server", route_group="Cyan"),
        _body(federated_from="partner-server", route_group="raven-route-routed"),
        _body(user_id=server_id),
        _body(user_id=server_id, route_group=TOKEN),  # not marked federated: route_group ignored
    ):
        channel = _AckChannel()
        c.on_message(channel, _Delivery(), None, body)
        assert channel.acked == [1]
    assert stored == [] and c.rabbit_channel.published == []


# --- b: a route group doesn't take a user out of __ANON__ -------------------------------------


def _handler(app, user_id):
    from raven.eud_handler.EudHandler import EudHandler

    handler = EudHandler.__new__(EudHandler)
    handler.app = app
    handler.is_ssl = True
    with app.app_context():
        handler.user = db.session.get(User, user_id)
    return handler


def test_eud_handler_binds_anon_and_the_route_group_for_a_route_only_user(app, people):
    with app.app_context():
        keys = _handler(app, people["routed"])._out_group_keys()
    assert keys == ["__ANON__.OUT", f"{TOKEN}.OUT"]


def test_eud_handler_no_anon_for_a_user_with_groups_of_its_own(app, people):
    with app.app_context():
        assert sorted(_handler(app, people["cyan"])._out_group_keys()) == sorted(["Cyan.OUT", f"{TOKEN}.OUT"])
        assert _handler(app, people["plain"])._out_group_keys() == ["Cyan.OUT"]


def test_offline_team_chat_for_anon_includes_route_only_users(app, people):
    with app.app_context():
        from sqlalchemy import select

        uids = set(db.session.execute(offline_chat._readers_where(select(EUD.uid), [])).scalars())
        assert {"uid-routed", "uid-other"} <= uids
        assert "uid-plain" not in uids and "uid-cyan" not in uids
        assert offline_chat._user_reads(db.session, people["routed"], []) is True
        assert offline_chat._user_reads(db.session, people["plain"], []) is False


def test_marti_memberships_ignore_route_groups(app, people):
    from raven.blueprints.marti_api.group_marti_api import _memberships

    with app.app_context():
        anon = _group("__ANON__")
        db.session.commit()
        routed = db.session.get(User, people["routed"])
        assert sorted((m.direction, name) for m, name in _memberships(routed)) == [
            ("IN", "__ANON__"),
            ("OUT", "__ANON__"),
        ]
        assert all(m.group_id == anon.id for m, _ in _memberships(routed))
        cyan = db.session.get(User, people["cyan"])
        assert [name for _, name in _memberships(cyan)] == ["Cyan"]


def test_disconnect_of_a_route_only_user(app, people):
    c = _controller(app)
    log = []
    c._unbind_device_queue = lambda uid, bindings: log.extend(bindings)
    c.send_disconnect_cot("uid-routed", people["routed"])
    published = [k for e, k in c.rabbit_channel.published if e == "groups"]
    # Told to __ANON__ (what its device read), not to the partner's other routed users
    assert published == ["__ANON__.OUT"]
    assert ("groups", f"{TOKEN}.OUT") in log and ("groups", "__ANON__.OUT") in log


def test_disconnect_of_a_user_with_groups_skips_the_route_group(app, people):
    c = _controller(app)
    log = []
    c._unbind_device_queue = lambda uid, bindings: log.extend(bindings)
    c.send_disconnect_cot("uid-cyan", people["cyan"])
    assert [k for e, k in c.rabbit_channel.published if e == "groups"] == ["Cyan.OUT"]
    assert ("groups", f"{TOKEN}.OUT") in log and ("groups", "__ANON__.OUT") not in log


# --- c: a user just routed is bound live (fedhub_routing.bind_route -> EudHandler) -------------


class _HandlerChannel:
    is_open = True
    is_closing = False
    is_closed = False

    def __init__(self):
        self.bound = []
        self.unbound = []

    def queue_bind(self, exchange, queue, routing_key):
        self.bound.append((exchange, queue, routing_key))

    def queue_unbind(self, queue, exchange, routing_key):
        self.unbound.append((exchange, queue, routing_key))


def _live_handler(app, user_id, uid):
    handler = _handler(app, user_id)
    handler.uid = uid
    handler.rabbit_channel = _HandlerChannel()
    handler.is_consuming = True
    return handler


def _bind_message(uid, partner_id="partner-a"):
    from raven.fedhub_routing import bind_request

    return bind_request(uid, partner_id)


def test_bind_request_binds_a_routed_users_device_until_it_disconnects(app, people):
    handler = _live_handler(app, people["plain"], "uid-plain")
    with app.app_context():
        _member(db.session.get(User, people["plain"]), Group.query.filter_by(name=TOKEN).one())
        db.session.commit()
    handler.on_control_message(None, None, None, _bind_message("uid-plain"))
    assert handler.rabbit_channel.bound == [("groups", "uid-plain", f"{TOKEN}.OUT")]
    # Idempotent: asked twice, recorded once
    handler.on_control_message(None, None, None, _bind_message("uid-plain"))
    assert handler.bound_queues.count({"exchange": "groups", "routing_key": f"{TOKEN}.OUT", "queue": "uid-plain"}) == 1
    # Recorded like the bindings made at connect, so it goes when the device disconnects
    handler.unbind_rabbitmq_queues()
    assert ("groups", "uid-plain", f"{TOKEN}.OUT") in handler.rabbit_channel.unbound


def test_bind_request_refused_unless_the_user_is_in_that_route_group(app, people):
    import json

    # Not a member of TOKEN's route group (only of the other partner's)
    handler = _live_handler(app, people["other"], "uid-other")
    handler.on_control_message(None, None, None, _bind_message("uid-other"))
    # A membership that's switched off
    disabled = _live_handler(app, people["plain"], "uid-plain")
    with app.app_context():
        _member(db.session.get(User, people["plain"]), Group.query.filter_by(name=TOKEN).one(), enabled=False)
        db.session.commit()
    disabled.on_control_message(None, None, None, _bind_message("uid-plain"))
    # Never a bind-anything hook: only "<route token>.OUT" keys
    cyan = _live_handler(app, people["cyan"], "uid-cyan")
    for key in ("Cyan.OUT", f"{TOKEN}.IN", TOKEN, None):
        cyan.on_control_message(None, None, None, json.dumps({"action": "bind_route", "uid": "uid-cyan", "key": key}))
    # Meant for another device, or this connection was superseded
    cyan.on_control_message(None, None, None, _bind_message("uid-routed"))
    cyan.superseded = True
    cyan.on_control_message(None, None, None, _bind_message("uid-cyan"))
    for h in (handler, disabled, cyan):
        assert h.rabbit_channel.bound == []


def test_bind_route_asks_each_device_over_eud_control(app, people, monkeypatch):
    import json

    import pika

    from raven import fedhub_routing

    log = []

    class Channel:
        def exchange_declare(self, exchange, durable=False, exchange_type="direct"):
            log.append(("declare", exchange, durable, exchange_type))

        def basic_publish(self, exchange, routing_key, body, properties=None):
            log.append(("publish", exchange, routing_key, json.loads(body), properties.expiration))

    class Connection:
        def __init__(self, params):
            pass

        def channel(self):
            return Channel()

        def close(self):
            log.append(("closed",))

    monkeypatch.setattr(pika, "BlockingConnection", Connection)
    with app.app_context():
        assert fedhub_routing.bind_route([people["routed"], people["cyan"]], "partner-a") is True
    published = sorted(e[2] for e in log if e[0] == "publish")
    assert published == ["uid-cyan", "uid-routed"]
    assert all(
        e[1] == "eud_control" and e[3] == {"action": "bind_route", "uid": e[2], "key": f"{TOKEN}.OUT"} and e[4]
        for e in log
        if e[0] == "publish"
    )
    assert ("declare", "eud_control", True, "direct") in log and log[-1] == ("closed",)


def test_bind_route_with_rabbitmq_down_returns_false(app, people, monkeypatch, caplog):
    import logging

    import pika

    from raven import fedhub_routing

    def down(params):
        raise pika.exceptions.AMQPConnectionError("down")

    monkeypatch.setattr(pika, "BlockingConnection", down)
    with app.app_context(), caplog.at_level(logging.WARNING):
        assert fedhub_routing.bind_route([people["routed"]], "partner-a") is False
        # No devices: nothing to ask, RabbitMQ not needed
        assert fedhub_routing.bind_route([], "partner-a") is True
    assert any("couldn't ask connected devices to bind" in r.getMessage() for r in caplog.records)


def test_inbound_from_a_routed_partner_reaches_a_device_bound_by_bind_route(app, people, monkeypatch):
    """The whole inbound chain for a user routed while connected: the bridge sends the
    partner's event to the route group, cot_parser publishes it under that group's key, and
    that's the key bind_route had the user's live connection bind."""
    import json

    import pika

    from raven import fedhub_routing
    from tests.test_fedhub_bridge_routing import PARTNER_A, SERVER_A, _bridge, _inbound, _published

    token = route_token(PARTNER_A)
    with app.app_context():
        fedhub_routing.set_partner_routes(PARTNER_A, [people["plain"]])
        db.session.commit()

    # 1. bridge: the routed partner's event goes to its route group only
    bridge = _bridge(monkeypatch, local_groups=("Fed", "Cyan", token))
    bridge._handle_federated_event(_inbound(["Cyan", "Fed"], provenance=(SERVER_A,)), None)
    [body] = _published(bridge)
    assert body["target_groups"] == [token]

    # 2. cot_parser: published under the route group's key
    c = _controller(app)
    event = BeautifulSoup(body["cot"], "xml").find("event")
    c.route_cot(event, body["uid"], body.get("user_id"), body["target_groups"], False, route_group=_route_group_of(body))
    keys = [k for e, k in c.rabbit_channel.published if e == "groups"]
    assert keys == [f"{token}.OUT"]

    # 3. bind_route asks the routed user's live connection, which binds that same key
    requests = []

    class Channel:
        def exchange_declare(self, *a, **k):
            pass

        def basic_publish(self, exchange, routing_key, body, properties=None):
            requests.append((routing_key, body))

    class Connection:
        def __init__(self, params):
            pass

        def channel(self):
            return Channel()

        def close(self):
            pass

    monkeypatch.setattr(pika, "BlockingConnection", Connection)
    with app.app_context():
        assert fedhub_routing.bind_route([people["plain"]], PARTNER_A) is True
    assert [uid for uid, _ in requests] == ["uid-plain"]
    handler = _live_handler(app, people["plain"], "uid-plain")
    handler.on_control_message(None, None, None, requests[0][1])
    assert handler.rabbit_channel.bound == [("groups", "uid-plain", keys[0])]
    assert json.loads(requests[0][1])["key"] == keys[0]


def test_federated_event_never_changes_a_local_mission(app, people, monkeypatch):
    """A routed partner's <dest mission=...> must not reach the mission's subscribers or be
    stored as mission content: that would get past the route group."""
    server_id = _server_account(app)
    c = _controller(app)
    missions = []
    monkeypatch.setattr(c, "generate_mission_change", lambda uid, event: missions.append(uid))
    # Only the mission step is under test: the storage and delivery steps around it are no-ops
    for step in ("insert_cot", "parse_point", "parse_geochat", "queue_offline_chat", "parse_video",
                 "parse_stats", "record_fileshare_recipients", "route_cot", "update_federated_eud"):
        monkeypatch.setattr(c, step, lambda *a, **k: None)
    monkeypatch.setattr(c, "_point_item_parsers", [])
    for body in (
        _body(federated_from="partner-server", route_group=TOKEN),
        _body(user_id=server_id, federated_from="partner-server", route_group=TOKEN),
    ):
        channel = _AckChannel()
        c.on_message(channel, _Delivery(), None, body)
        assert channel.acked == [1]
    assert missions == []
    # A local device's event still makes its mission change
    channel = _AckChannel()
    c.on_message(channel, _Delivery(), None, _body())
    assert missions == [SENDER]


# --- hardening: who federates, and unbinding that fails closed ---------------------------------


class _BodyChannel(_Channel):
    def __init__(self):
        super().__init__()
        self.bodies = []

    def basic_publish(self, exchange, routing_key, body, properties=None):
        super().basic_publish(exchange, routing_key, body, properties)
        self.bodies.append((exchange, routing_key, json.loads(body)))


def test_route_cot_names_the_publishing_account_for_the_bridge(app, people):
    # The bridge federates an event only as the account it was published as: a TLS device or
    # a web user has one; a plain-TCP client (user_id None) and federated events don't
    c = _controller(app)
    c.rabbit_channel = _BodyChannel()
    sa = BeautifulSoup(
        '<event version="2.0" uid="uid-plain" type="a-f-G-U-C" how="m-g" time="2026-01-01T00:00:00Z" '
        'start="2026-01-01T00:00:00Z" stale="2026-01-01T00:00:00Z"><point lat="0" lon="0" hae="0" ce="9" le="9"/>'
        "<detail/></event>",
        "xml",
    ).find("event")
    c.route_cot(sa, "uid-plain", people["plain"])
    c.route_cot(sa, "uid-plain", None)
    c.route_cot(_chat(["ROUTED"]), SENDER, 1, [TOKEN], False, route_group=TOKEN)
    users = [(e, body.get("user_id")) for e, _, body in c.rabbit_channel.bodies]
    assert users == [("groups", people["plain"]), ("groups", None), ("dms", None)]


def test_disconnect_notice_names_the_account(app, people):
    c = _controller(app)
    c.rabbit_channel = _BodyChannel()
    c._unbind_device_queue = lambda uid, bindings: None
    c.send_disconnect_cot("uid-cyan", people["cyan"])
    assert [body.get("user_id") for e, _, body in c.rabbit_channel.bodies if e == "groups"] == [people["cyan"]]


def test_dest_by_shared_callsign_goes_to_the_checked_device_only(app, people):
    # A plain-TCP or other device using callsign ROUTED shares the "ROUTED" queue: the DM goes
    # to uid-routed's own key, which only that device consumes
    c = _controller(app)
    c.route_cot(_chat(["ROUTED"]), SENDER, 1, [TOKEN], False, route_group=TOKEN)
    assert c.rabbit_channel.published == [("dms", "uid-routed")]


def test_unbind_request_unbinds_a_device_no_longer_routed(app, people):
    import json as _json

    from raven.fedhub_routing import unbind_request

    handler = _live_handler(app, people["plain"], "uid-plain")
    entry = {"exchange": "groups", "routing_key": f"{TOKEN}.OUT", "queue": "uid-plain"}
    handler._own_list("bound_queues").append(dict(entry))
    handler.on_control_message(None, None, None, unbind_request("uid-plain", "partner-a"))
    assert handler.rabbit_channel.unbound == [("groups", "uid-plain", f"{TOKEN}.OUT")]
    assert entry not in handler.bound_queues
    # Only route keys, only for this device
    for key in ("Cyan.OUT", TOKEN, None):
        handler.on_control_message(
            None, None, None, _json.dumps({"action": "unbind_route", "uid": "uid-plain", "key": key})
        )
    handler.on_control_message(None, None, None, unbind_request("uid-cyan", "partner-a"))
    assert len(handler.rabbit_channel.unbound) == 1


def test_unbind_request_kept_while_still_a_member(app, people):
    from raven.fedhub_routing import unbind_request

    # cyan was routed again meanwhile (an enabled OUT membership of TOKEN's group)
    handler = _live_handler(app, people["cyan"], "uid-cyan")
    handler.on_control_message(None, None, None, unbind_request("uid-cyan", "partner-a"))
    assert handler.rabbit_channel.unbound == []


def test_unbind_request_that_fails_disconnects_the_device(app, people):
    from raven.fedhub_routing import unbind_request

    handler = _live_handler(app, people["plain"], "uid-plain")

    def broken(**kwargs):
        raise RuntimeError("channel error")

    handler.rabbit_channel.queue_unbind = broken
    closed = []
    handler.close_connection = lambda: closed.append(True)
    handler.on_control_message(None, None, None, unbind_request("uid-plain", "partner-a"))
    assert closed == [True]


def test_disconnect_request_drops_the_route_binding_first(app, people):
    from raven.fedhub_routing import disconnect_request

    handler = _live_handler(app, people["cyan"], "uid-cyan")

    class Sock:
        def shutdown(self, how):
            pass

    handler.request = Sock()
    handler.on_control_message(None, None, None, disconnect_request("uid-cyan", "partner-a"))
    # Unbound whatever the membership says (the superseded close won't unbind its queue)
    assert handler.rabbit_channel.unbound == [("groups", "uid-cyan", f"{TOKEN}.OUT")]
    assert handler.superseded is True


def _rabbit(monkeypatch, connect_fails=0, unbind_fails=False, publish_fails=0):
    """pika.BlockingConnection that fails the first ``connect_fails`` connections, every
    queue_unbind (``unbind_fails``) and the first ``publish_fails`` control publishes."""
    import pika

    log = {"connections": 0, "unbound": [], "control": []}
    state = {"publish_fails": publish_fails}

    class Channel:
        is_open = True

        def queue_declare(self, queue, passive=False):
            pass

        def queue_unbind(self, exchange, queue, routing_key):
            if unbind_fails:
                raise RuntimeError("unbind refused")
            log["unbound"].append((queue, routing_key))

        def exchange_declare(self, *a, **k):
            pass

        def basic_publish(self, exchange, routing_key, body, properties=None):
            if state["publish_fails"]:
                state["publish_fails"] -= 1
                raise pika.exceptions.AMQPConnectionError("down")
            log["control"].append((routing_key, json.loads(body)))

        def close(self):
            pass

    class Connection:
        def __init__(self, params):
            log["connections"] += 1
            if log["connections"] <= connect_fails:
                raise pika.exceptions.AMQPConnectionError("down")

        def channel(self):
            return Channel()

        def close(self):
            pass

    monkeypatch.setattr(pika, "BlockingConnection", Connection)
    return log


def test_unbind_route_unbinds_directly(app, people, monkeypatch):
    from raven import fedhub_routing

    log = _rabbit(monkeypatch)
    with app.app_context():
        assert fedhub_routing.unbind_route([people["routed"]], "partner-a") is True
    assert log["unbound"] == [("uid-routed", f"{TOKEN}.OUT")] and log["control"] == []


def test_unbind_route_falls_back_to_asking_the_device(app, people, monkeypatch):
    from raven import fedhub_routing

    log = _rabbit(monkeypatch, unbind_fails=True)
    with app.app_context():
        assert fedhub_routing.unbind_route([people["routed"]], "partner-a") is True
    assert log["control"] == [("uid-routed", {"action": "unbind_route", "uid": "uid-routed", "key": f"{TOKEN}.OUT"})]


def test_unbind_route_falls_back_to_a_disconnect(app, people, monkeypatch):
    from raven import fedhub_routing

    # RabbitMQ refuses the first two connections (the unbind, the unbind request)
    log = _rabbit(monkeypatch, connect_fails=2)
    with app.app_context():
        assert fedhub_routing.unbind_route([people["routed"]], "partner-a") is True
    assert log["control"] == [
        ("uid-routed", {"action": "disconnect", "uid": "uid-routed", "unbind_route": f"{TOKEN}.OUT"})
    ]


def test_unbind_route_with_rabbitmq_down_logs_an_error(app, people, monkeypatch, caplog):
    import logging

    from raven import fedhub_routing

    _rabbit(monkeypatch, connect_fails=99)
    with app.app_context(), caplog.at_level(logging.WARNING):
        assert fedhub_routing.unbind_route([people["routed"]], "partner-a") is False
        assert fedhub_routing.unbind_route([], "partner-a") is True
    errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
    assert any("uid-routed" in m and "partner-a" in m and "until they reconnect" in m for m in errors)
