"""Standalone Federation Hub bridge daemon.

Bridges Raven's local CoT bus (RabbitMQ `groups` exchange) to Federation
Hub's FIG protocol (gRPC over mTLS on the broker's v2 port). Federation Hub
only relays what a federate actually hands it -- this is the piece that does
that handing-off.

Users routing (raven/fedhub_routing.py, the Federation Hub page's "Users
routing" tab) is the only thing that federates, and every path fails closed:
* Out: only events from users routed to at least one partner are sent, once
  each, tagged with their partners' route tokens. Anything else (unrouted
  users, node/web events, unknown senders, a failed route lookup) is dropped.
* In: an event is delivered only if it can be traced to a partner that has
  routed users here, and then only to that partner's route group (its routed
  users). Events from unrouted or unidentifiable partners are dropped before
  anything is stored. A partner with no routed users shares nothing either way.
The old "Fed group" (RAVEN_FEDHUB_FEDERATE_GROUP) is gone: migration
c5f1a7d93e20 retires it once, on upgrade, and the setting is ignored.

Deliberately its OWN systemd service / OS process (like cot_parser and
eud_handler already are), never imported by or run inside the main `raven`
process. raven.app's gevent.monkey.patch_all() makes ordinary
threading.Thread a cooperative greenlet sharing one real OS thread with the
whole web server, and this bridge's workload -- multi-frame pika blocking
reads, a Queue handed between threads, a subprocess spawned to work around
the pika issue -- turned out to be unreliable inside that patched process no
matter how it was wired: a straight in-process consumer hung forever on any
message that needed multi-frame delivery; moving it to gevent's real-thread
threadpool fixed the hang but broke Queue and logging's internal locks
crossing the greenlet/thread boundary; spawning a dedicated unpatched
subprocess worker for just the RabbitMQ leg worked in isolation but gevent's
patched subprocess.Popen (and, after restoring the real Popen class, the
module-level _fork_exec global it also blanks out) turned even spawning that
subprocess into its own fight, and after finally winning that fight too, the
retry loop wrapping it silently stopped respawning after the first worker
died -- never proven root-caused, and not worth chasing further inside a
process this hostile to the workload. None of this is a problem here:
nothing else competes for this process's one thread of control, so
threading.Queue and pika.BlockingConnection.start_consuming() just work, the
same way they did in every standalone diagnostic script used to debug this
all along.
"""

import logging
import os
import queue
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from logging.handlers import TimedRotatingFileHandler
from xml.etree.ElementTree import Element, SubElement, tostring

import grpc
import json
import pika
import yaml
from bs4 import BeautifulSoup
from flask import Flask

from raven.defaultconfig import DefaultConfig
from raven.extensions import db, logger
from raven import fedhub_names
from raven.fedhub_routing import ROUTED_MARKER, is_partner_token, is_route_token, route_token
from raven.functions import datetime_from_iso8601_string, iso8601_string_from_datetime
from raven.proto.federation import fig_pb2, fig_pb2_grpc

# SQLAlchemy resolves string-based relationships (e.g. EUD's
# secondary="groups_missions") against every mapped class in the registry,
# not just the ones a given query touches -- the whole model graph has to be
# imported before the first query runs, the same as cot_parser.py does.
# User and Role are deliberately NOT imported here: they mix in
# Flask-Security's FsUserMixin, which needs fsqla.FsModels.set_db_info(db)
# called first (see create_app()) or class definition itself blows up.
from raven.models.Alert import Alert
from raven.models.CasEvac import CasEvac
from raven.models.Certificate import Certificate
from raven.models.Chatrooms import Chatroom
from raven.models.ChatroomsUids import ChatroomsUids
from raven.models.CITrap import CITrap
from raven.models.CoT import CoT
from raven.models.DataPackage import DataPackage
from raven.models.DeviceProfiles import DeviceProfiles
from raven.models.EUD import EUD
from raven.models.EUDStats import EUDStats
from raven.models.GeoChat import GeoChat
from raven.models.Group import Group
from raven.models.GroupMission import GroupMission
from raven.models.GroupUser import GroupUser
from raven.models.Icon import Icon
from raven.models.Marker import Marker
from raven.models.Meshtastic import MeshtasticChannel
from raven.models.Mission import Mission
from raven.models.MissionChange import MissionChange
from raven.models.MissionContentMission import MissionContentMission
from raven.models.MissionInvitation import MissionInvitation
from raven.models.MissionLogEntry import MissionLogEntry
from raven.models.MissionUID import MissionUID
from raven.models.Point import Point
from raven.models.RBLine import RBLine
from raven.models.Team import Team
from raven.models.VideoRecording import VideoRecording
from raven.models.VideoStream import VideoStream
from raven.models.WebAuthn import WebAuthn
from raven.models.ZMIST import ZMIST

# How long a direct message this bridge sent is remembered, to drop the hub's
# echo of it. It only needs to survive one round trip through the hub, so a
# few seconds of slack is generous.
_LOOPBACK_GUARD_SECONDS = 10

# How long _RoundTripLog remembers the last event it saw for a uid, and how far
# apart two timestamps of "the same event" may be: a CoT time survives the trip
# through the hub as whole milliseconds, give or take a rounding step.
_ROUND_TRIP_RETENTION_SECONDS = 3600
_ROUND_TRIP_TOLERANCE_MS = 5
_ROUND_TRIP_PRUNE_ABOVE = 4096

# The watchdog (FigFederateClient._watchdog_loop) asks the hub this often whether it
# still lists this bridge's connection, and reconnects after this many misses in a row.
WATCHDOG_INTERVAL_SECONDS = 60

# How long the set of local group names (which route groups exist, see _route_groups) is cached
_LOCAL_GROUPS_CACHE_SECONDS = 30

# Per-user routing (raven/fedhub_routing.py): how long a sender's routed partners are cached
# (see _route_tokens), how long the hub's "which partner is this server id" answer is
# reused after a success / failure (see _source_partner), and how often a failed lookup or
# an event that can't be put down to a partner is logged
_ROUTES_CACHE_SECONDS = 10
_ROUTES_CACHE_MAX = 4096
_PARTNER_IDS_CACHE_SECONDS = 60
_PARTNER_IDS_FAILURE_SECONDS = 30
_ROUTING_LOG_SECONDS = 600
# After a failed database read, the last good answer (user routes, local groups) is used for
# at most this long after it was read; then routing fails closed (nothing sent, inbound dropped)
_ROUTING_STALE_SECONDS = 60
# A provenance id the cached partner ids don't know makes the bridge ask the hub again (a
# partner that just reconnected has a new full id), but not more often than this: provenance
# is set by the sender, so made-up ids mustn't turn into a flood of hub requests
_PARTNER_IDS_MIN_REFRESH_SECONDS = 15


WATCHDOG_MISSES_BEFORE_RECONNECT = 2


def _millis_from_iso8601(value: str | None) -> int:
    if not value:
        return int(datetime.now(timezone.utc).timestamp() * 1000)
    return int(datetime_from_iso8601_string(value).timestamp() * 1000)


def _iso8601_from_millis(value: int) -> str:
    if not value:
        return iso8601_string_from_datetime(datetime.now(timezone.utc))
    return iso8601_string_from_datetime(datetime.fromtimestamp(value / 1000, tz=timezone.utc))


def cot_xml_to_geoevent(cot_xml: str) -> fig_pb2.GeoEvent | None:
    """Flatten a Raven-internal CoT <event/> into the wire shape Federation
    Hub's FIG protocol expects. The full <detail> block is carried verbatim
    in `other` so a Raven peer on the other end can reconstruct the event
    with zero fidelity loss (see geoevent_to_cot_xml) -- the individual
    contact/__group/status/track fields below are populated too, but only
    as a best-effort fallback for a genuine TAK Server federate that doesn't
    know to look at `other`.
    """
    soup = BeautifulSoup(cot_xml, "xml")
    event = soup.find("event")
    if not event:
        return None

    point = event.find("point")
    detail = event.find("detail")
    contact = detail.find("contact") if detail else None
    group = detail.find("__group") if detail else None
    status = detail.find("status") if detail else None
    track = detail.find("track") if detail else None

    def f(tag, attr, default="0"):
        return float(tag[attr]) if tag and tag.has_attr(attr) else float(default)

    geo = fig_pb2.GeoEvent(
        sendTime=_millis_from_iso8601(event.get("time")),
        startTime=_millis_from_iso8601(event.get("start")),
        staleTime=_millis_from_iso8601(event.get("stale")),
        lat=f(point, "lat"),
        lon=f(point, "lon"),
        hae=f(point, "hae"),
        ce=f(point, "ce", "9999999"),
        le=f(point, "le", "9999999"),
        uid=event.get("uid", ""),
        type=event.get("type", ""),
        other=str(detail) if detail else "",
    )
    if contact and contact.has_attr("callsign"):
        geo.screenName = contact["callsign"]
    if contact and contact.has_attr("phone"):
        geo.phone = contact["phone"]
    if group and group.has_attr("name"):
        geo.groupName = group["name"]
    if group and group.has_attr("role"):
        geo.groupRole = group["role"]
    if status and status.has_attr("battery"):
        geo.battery = int(float(status["battery"]))
    if track and track.has_attr("course"):
        geo.course = float(track["course"])
    if track and track.has_attr("speed"):
        geo.speed = float(track["speed"])
    return geo


def _names_another_device(geo: fig_pb2.GeoEvent) -> bool:
    """Whether the event's <link relation="p-p"> names a uid other than the event's own."""
    if not geo.other:
        return False
    try:
        link = BeautifulSoup(geo.other, "xml").find("link", attrs={"relation": "p-p"})
    except Exception:
        return False
    return bool(link and link.get("uid") and link["uid"] != geo.uid)


def _is_device_event(geo: fig_pb2.GeoEvent) -> bool:
    """True for a TAK client's own SA (it carries <takv>) or its going-offline
    notice, as opposed to something the device shared (marker, shape, chat)."""
    return geo.type == "t-x-d-d" or "<takv" in (geo.other or "")


class _RoundTripLog:
    """The newest event per CoT uid that went one way through this bridge, to recognise it
    when it comes back the other way.

    Events come back: Federation Hub echoes a server's own traffic to it, a partner server
    can hand it back, and cot_parser publishes an event the bridge injected once per group
    it belongs to. Every one of those copies carries the CoT time of the original, so that
    is what identifies it, however many copies there are and however late they arrive.
    (Dropping only the first copy seen within a few seconds, as this used to, let the rest
    through: a local device's own position came back as the partner's, and the device was
    listed as federated from that partner the moment it disconnected here.)

    A device's own SA is only ever produced by that device, so anything for its uid that is
    not newer than the last one seen is the same event or a stale replay. Anything else
    (a marker, a shape) can be edited by another device whose clock runs behind, so only an
    identical time counts as the same event.
    """

    def __init__(self):
        self._entries = {}  # uid -> (monotonic time recorded, CoT time in ms)
        self._lock = threading.Lock()

    def remember(self, geo: fig_pb2.GeoEvent):
        now = time.monotonic()
        with self._lock:
            previous = self._entries.get(geo.uid)
            send_time = geo.sendTime
            if previous and _is_device_event(geo) and now - previous[0] < _ROUND_TRIP_RETENTION_SECONDS:
                send_time = max(send_time, previous[1])
            self._entries[geo.uid] = (now, send_time)
            if len(self._entries) > _ROUND_TRIP_PRUNE_ABOVE:
                for uid in [
                    uid
                    for uid, (at, _) in self._entries.items()
                    if now - at >= _ROUND_TRIP_RETENTION_SECONDS
                ]:
                    del self._entries[uid]

    def seen(self, geo: fig_pb2.GeoEvent) -> bool:
        with self._lock:
            entry = self._entries.get(geo.uid)
        if entry is None or time.monotonic() - entry[0] >= _ROUND_TRIP_RETENTION_SECONDS:
            return False
        if _is_device_event(geo):
            return geo.sendTime <= entry[1] + _ROUND_TRIP_TOLERANCE_MS
        return abs(geo.sendTime - entry[1]) <= _ROUND_TRIP_TOLERANCE_MS


def geoevent_to_cot_xml(geo: fig_pb2.GeoEvent) -> str:
    """Reverse of cot_xml_to_geoevent. `how` isn't part of the FIG wire
    format at all, so it can't be round-tripped -- default to machine/GPS,
    which is what every position-reporting EUD sends anyway.
    """
    event = Element(
        "event",
        {
            "version": "2.0",
            "uid": geo.uid,
            "type": geo.type,
            "how": "m-g",
            "time": _iso8601_from_millis(geo.sendTime),
            "start": _iso8601_from_millis(geo.startTime),
            "stale": _iso8601_from_millis(geo.staleTime),
        },
    )
    SubElement(
        event,
        "point",
        {
            "lat": str(geo.lat),
            "lon": str(geo.lon),
            "hae": str(geo.hae),
            "ce": str(geo.ce or 9999999),
            "le": str(geo.le or 9999999),
        },
    )

    detail_parsed = None
    if geo.other:
        try:
            detail_parsed = BeautifulSoup(geo.other, "xml").find("detail")
        except Exception:
            detail_parsed = None

    if detail_parsed:
        # Re-attach the peer's own <detail> verbatim under our fresh <event>.
        event.append(_bs4_to_etree(detail_parsed))
    else:
        detail = SubElement(event, "detail")
        if geo.screenName or geo.phone:
            attrs = {}
            if geo.screenName:
                attrs["callsign"] = geo.screenName
            if geo.phone:
                attrs["phone"] = geo.phone
            SubElement(detail, "contact", attrs)
        if geo.groupName or geo.groupRole:
            attrs = {}
            if geo.groupName:
                attrs["name"] = geo.groupName
            if geo.groupRole:
                attrs["role"] = geo.groupRole
            SubElement(detail, "__group", attrs)
        if geo.battery:
            SubElement(detail, "status", {"battery": str(geo.battery)})
        if geo.course or geo.speed:
            SubElement(detail, "track", {"course": str(geo.course), "speed": str(geo.speed)})

    return tostring(event).decode("utf-8")


def _bs4_to_etree(tag) -> Element:
    element = Element(tag.name, {k: str(v) for k, v in tag.attrs.items()})
    children = tag.find_all(recursive=False)
    if not children:
        text = tag.get_text()
        element.text = text if text else None
    for child in children:
        element.append(_bs4_to_etree(child))
    return element


# GeoEvent.other is a free-form string that both ends of this bridge control
# entirely, so it doubles as an envelope: a position/contact CoT stores just
# its <detail> block there (see cot_xml_to_geoevent), but a direct message
# needs the *whole* event forwarded verbatim (its <dest> tag lives outside
# <detail>) plus which specific recipient this delivery is for -- a single
# DM CoT can carry more than one <dest> (one cot_parser publish per
# recipient), so the routing key has to travel explicitly rather than be
# re-derived by re-parsing <dest> on the inbound side, or a multi-recipient
# DM's other remote recipients all collapse onto whichever <dest> happens to
# parse first. Format: "RAWDM:<routing_key>\x00<raw cot xml>".
_DM_MARKER = "RAWDM:"


class FigFederateClient:
    # Guards the per-user routing caches (see _route_tokens, _source_partner), which the
    # outbound, DM and inbound threads all use. On the class so that a client built without
    # __init__ (the tests) has one too; the caches themselves are made on first use.
    _routing_lock = threading.Lock()

    def __init__(self, context):
        self.context = context
        cfg = context.app.config
        self.self_uid = cfg.get("RAVEN_FEDHUB_FEDERATE_UID")
        # What this bridge last injected from the hub, and what it last sent
        # to the hub, per CoT uid (see _RoundTripLog). _sent is how
        # _handle_federated_event tells "our own event, come back" from "a
        # genuinely remote federate whose uid happens to collide with a local
        # one" (a real case: the same physical device can be enrolled on two
        # servers, e.g. after a client reconnected to the wrong one -- its
        # newer events from the other server are real, current data, and
        # shouldn't be dropped just because a local EUD shares the uid).
        self._injected = _RoundTripLog()
        self._sent = _RoundTripLog()
        # uid -> monotonic time a direct message from it was last sent
        # outbound (see _on_dm_message), to drop the hub's echo of it.
        self._recently_sent_dms = {}
        self._recently_sent_dms_lock = threading.Lock()
        self._outbound_queue = queue.Queue()

        # uid -> callsign for every remote member we've heard from over the
        # gRPC inbound stream since this process started -- the roster the
        # DM bridge binds the `dms` exchange against (see
        # _dm_outbound_loop). Deliberately in-memory rather than the EUD
        # table's federated_from column: an EUD can predate this bridge
        # (already known locally, so never got that column set) and still
        # be a perfectly real remote federate once it starts sending events.
        self._known_remote_members = {}
        self._known_remote_members_lock = threading.Lock()

        # See _local_group_names
        self._local_groups = None
        self._local_groups_at = 0.0

        # Incoming federated CoT is attributed to this system account so it
        # flows through cot_parser's normal per-user group lookup (which is
        # what persists it, feeds the web map's socketio "point"/"eud"
        # events, and republishes it to the `groups` exchange) -- the same
        # path an EUD's own CoT takes, rather than only reaching TAK
        # protocol clients via a direct `groups` publish.
        with context:
            from raven.models.user import User

            federate_user = db.session.execute(
                db.session.query(User).filter_by(username=cfg.get("RAVEN_FEDHUB_FEDERATE_USERNAME"))
            ).first()
            self.federate_user_id = federate_user[0].id if federate_user else None
            if self.federate_user_id is None:
                logger.error(
                    "Federation Hub bridge: system account '{}' not found -- "
                    "inbound federated CoT won't be attributed to a group".format(
                        cfg.get("RAVEN_FEDHUB_FEDERATE_USERNAME")
                    )
                )

        self._cfg = cfg
        self._channel_lock = threading.Lock()
        self._stream_generation = 0
        self._channel = self._build_grpc_channel(cfg)
        self._stub = fig_pb2_grpc.FederatedChannelStub(self._channel)

    def start(self):
        threading.Thread(target=self._grpc_loop, name="fedhub-inbound", daemon=True).start()
        threading.Thread(target=self._server_event_loop, name="fedhub-server-event", daemon=True).start()
        threading.Thread(target=self._outbound_consumer_loop, name="fedhub-outbound", daemon=True).start()
        threading.Thread(target=self._dm_outbound_loop, name="fedhub-dm-outbound", daemon=True).start()
        if self._cfg.get("RAVEN_FEDHUB_API_ADDRESS"):
            threading.Thread(target=self._watchdog_loop, name="fedhub-watchdog", daemon=True).start()

    # -- watchdog: recover from a hub that silently forgot this bridge ------

    # The two streams only reconnect when gRPC reports an error. When the
    # hub restarts, or the bridge connects while the hub is still starting
    # (both happen when a server updates and restarts), the hub can end up
    # with no live registration for this bridge while the bridge's calls
    # stay open without error. Nothing flows either way and nothing is
    # logged, until someone restarts the bridge by hand. The hub's own
    # active-connections list is the ground truth, so check it.

    def _registered_with_hub(self, request) -> bool:
        r = request("GET", "/getActiveConnections")
        r.raise_for_status()
        prefix = f"{self.self_uid}-"
        return any(str(c.get("connectionId", "")).startswith(prefix) for c in (r.json() or []))

    def _watchdog_tick(self, request, misses: int) -> int:
        """One check. Returns the new count of misses in a row."""
        try:
            present = self._registered_with_hub(request)
        except Exception as e:  # noqa: BLE001 -- hub API down or not set up: can't tell
            logger.debug(f"Federation Hub bridge watchdog: couldn't ask the hub ({e})")
            return misses
        if present:
            return 0
        misses += 1
        if misses < WATCHDOG_MISSES_BEFORE_RECONNECT:
            return misses
        logger.warning(
            "Federation Hub bridge: the hub no longer lists this bridge's connection "
            "(it probably restarted) -- reconnecting"
        )
        self._reconnect()
        return 0

    def _watchdog_loop(self):
        from raven import fedhub_names

        request = fedhub_names.request_fn(self._cfg)
        misses = 0
        while True:
            time.sleep(WATCHDOG_INTERVAL_SECONDS)
            misses = self._watchdog_tick(request, misses)

    def _reconnect(self):
        """Swap in a fresh gRPC channel and close the old one. Closing cancels both
        streams; their loops reconnect on the new channel after their usual 5s."""
        with self._channel_lock:
            old = self._channel
            self._channel = self._build_grpc_channel(self._cfg)
            self._stub = fig_pb2_grpc.FederatedChannelStub(self._channel)
        try:
            old.close()
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Federation Hub bridge: closing the old channel failed: {e}")

    def _build_grpc_channel(self, cfg) -> grpc.Channel:
        with open(cfg.get("RAVEN_FEDHUB_FEDERATE_CA"), "rb") as f:
            ca = f.read()
        with open(cfg.get("RAVEN_FEDHUB_FEDERATE_CERT"), "rb") as f:
            cert = f.read()
        with open(cfg.get("RAVEN_FEDHUB_FEDERATE_KEY"), "rb") as f:
            key = f.read()
        creds = grpc.ssl_channel_credentials(root_certificates=ca, private_key=key, certificate_chain=cert)
        # ServerEventStream is held open indefinitely (see _server_event_loop)
        # with nothing else on the channel to naturally surface a dead TCP
        # connection -- observed in production going silent for hours with
        # no error logged at all: items kept landing in _outbound_queue, but
        # nothing was reaching the hub, because the underlying connection had
        # died without grpc's channel state noticing. HTTP/2 keepalive pings
        # give it something to time out on, so a dead connection gets
        # detected and the channel reconnects instead of stalling forever.
        # A 30s ping interval was fine while the broker was also forcibly
        # dropping every client stream every 15s (clientTimeoutTime in its
        # own config) anyway -- but once that was raised, the broker's own
        # ping-flood protection started closing the connection itself
        # (GOAWAY: too_many_pings) roughly every 60s instead. 5 minutes is
        # comfortably past what a Federation Hub-scale broker tolerates
        # while still catching a genuinely dead connection well before it'd
        # go unnoticed for hours.
        options = [
            ("grpc.keepalive_time_ms", 300000),
            ("grpc.keepalive_timeout_ms", 20000),
            ("grpc.keepalive_permit_without_calls", 1),
            ("grpc.http2.max_pings_without_data", 0),
        ]
        return grpc.secure_channel(cfg.get("RAVEN_FEDHUB_BROKER_ADDRESS"), creds, options=options)

    # -- outbound: local group traffic -> Federation Hub --------------------

    def _outbound_consumer_loop(self):
        cfg = self.context.app.config
        while True:
            try:
                credentials = pika.PlainCredentials(
                    cfg.get("RAVEN_RABBITMQ_USERNAME"), cfg.get("RAVEN_RABBITMQ_PASSWORD")
                )
                connection = pika.BlockingConnection(
                    pika.ConnectionParameters(
                        host=cfg.get("RAVEN_RABBITMQ_SERVER_ADDRESS"), credentials=credentials, heartbeat=0
                    )
                )
                channel = connection.channel()
                channel.queue_declare(queue="fedhub_federate", exclusive=True)
                # `groups` is a topic exchange (routing keys are
                # "<group name>.OUT"/".IN"), so a single "*.OUT" binding
                # dynamically covers every group's outbound traffic with no
                # per-group bindings to add or refresh as groups come and go.
                # _on_outbound_message then keeps only routed users' events.
                channel.queue_bind(exchange="groups", queue="fedhub_federate", routing_key="*.OUT")

                def on_message(ch, method, properties, body):
                    try:
                        message = json.loads(body)
                    except (TypeError, ValueError):
                        return
                    routing_key = method.routing_key or ""
                    if not routing_key.endswith(".OUT"):
                        return
                    # Only routed users' events are sent (_on_outbound_message drops the
                    # rest), from whichever group cot_parser published them to, __ANON__
                    # included: an admin chose to federate that user.
                    self._on_outbound_message(message, routing_key[: -len(".OUT")])

                channel.basic_consume(queue="fedhub_federate", on_message_callback=on_message, auto_ack=True)
                logger.info("Federation Hub bridge bound to all groups (sends routed users' events only)")
                channel.start_consuming()
            except BaseException:
                logger.error(traceback.format_exc())
            time.sleep(5)

    def _on_outbound_message(self, message: dict, group_name: str):
        uid = message.get("uid")
        if not uid or uid == self.self_uid:
            return
        # A route group (one per partner with routed users, see raven/fedhub_routing.py) only
        # ever carries what this bridge delivered into it from that partner. Its members are
        # receive-only, so nothing local is published to it, and handing it back to the hub
        # would echo the partner's own traffic.
        if is_route_token(group_name):
            return
        # Users routing is the only way to federate: a sender that isn't routed to any partner
        # (an unrouted user, a node or web event, an unknown uid, or a failed lookup) sends
        # nothing.
        # message["user_id"]: the account cot_parser published it as (route_cot), set only for
        # a TLS-authenticated device or a logged-in web user
        tokens = self._route_tokens(uid, message.get("user_id"))
        if not tokens:
            return

        geo = cot_xml_to_geoevent(message.get("cot", ""))
        if geo is None:
            logger.warning(f"FEDHUB outbound: cot_xml_to_geoevent returned None for uid={uid}")
            return
        if self._injected.seen(geo):
            # We injected this event from the hub -- don't hand it back, on
            # any of the groups cot_parser publishes it to.
            return
        # cot_parser publishes an event once per group its sender is in, so the same event
        # comes through here once per group. Only the first copy is sent: a routed partner's
        # share filter lets only its route token through and the hub strips every other name
        # before delivering (FederationHubBrokerService.removeFilteredGroups), so every copy
        # would reach it as the same [token] event.
        if self._sent.seen(geo):
            return
        self._sent.remember(geo)
        # The group name rides along for information (the hub strips it for routed partners).
        # ROUTED_MARKER is blocked by the share rule of every partner without routed users
        # (fedhub_routing.enforce_routing), so routed users reach only their own partners.
        groups = [] if group_name == "__ANON__" else [group_name]
        groups += [t for t in tokens if t != group_name]
        groups.append(ROUTED_MARKER)
        self._outbound_queue.put(fig_pb2.FederatedEvent(event=geo, federateGroups=groups))
        logger.info(f"FEDHUB outbound: queued uid={uid} group='{group_name}'")

    # -- outbound: direct messages to a remote federated member -------------

    def _dm_outbound_loop(self):
        # Direct messages don't go through `groups` -- cot_parser publishes
        # them straight to the `dms` exchange (a `direct` exchange) with the
        # *recipient's* own uid/callsign as the routing key, which only ever
        # has a bound queue while that recipient is actually connected to
        # *this* server. A remote federated member is never connected here,
        # so with no matching binding the message is just dropped -- unless
        # we bind for them too. `direct` exchanges need one exact-match
        # binding per key (no wildcard), so this queue's bindings are kept
        # in sync with self._known_remote_members as it grows, which needs
        # start_consuming()'s blocking pump replaced with a manual one so
        # there's a place to periodically add new bindings.
        cfg = self.context.app.config
        while True:
            try:
                credentials = pika.PlainCredentials(
                    cfg.get("RAVEN_RABBITMQ_USERNAME"), cfg.get("RAVEN_RABBITMQ_PASSWORD")
                )
                connection = pika.BlockingConnection(
                    pika.ConnectionParameters(
                        host=cfg.get("RAVEN_RABBITMQ_SERVER_ADDRESS"), credentials=credentials, heartbeat=0
                    )
                )
                channel = connection.channel()
                channel.queue_declare(queue="fedhub_dms", exclusive=True)

                def on_message(ch, method, properties, body):
                    try:
                        message = json.loads(body)
                    except (TypeError, ValueError):
                        return
                    self._on_dm_message(message, method.routing_key)

                channel.basic_consume(queue="fedhub_dms", on_message_callback=on_message, auto_ack=True)

                bound_keys = set()
                while True:
                    with self._known_remote_members_lock:
                        roster = dict(self._known_remote_members)
                    for uid, callsign in roster.items():
                        for key in (uid, callsign):
                            if key and key not in bound_keys:
                                channel.queue_bind(exchange="dms", queue="fedhub_dms", routing_key=key)
                                bound_keys.add(key)
                    connection.process_data_events(time_limit=2)
            except BaseException:
                logger.error(traceback.format_exc())
            time.sleep(5)

    def _on_dm_message(self, message: dict, routing_key: str):
        uid = message.get("uid")
        cot_xml = message.get("cot", "")
        if not uid or uid == self.self_uid or not cot_xml:
            return
        # Direct messages pass the hub's group filters too: only a routed user's go out,
        # tagged with its route tokens, so they reach members of its partners only. A user
        # who isn't routed (or whose routes can't be read) can't message federated members.
        # ROUTED_MARKER keeps them from partners without routed users.
        tokens = self._route_tokens(uid, message.get("user_id"))
        if not tokens:
            logger.info(f"FEDHUB outbound: dropped DM from uid={uid} to '{routing_key}': sender isn't routed")
            return
        # routing_key is which of this CoT's (possibly several -- a single
        # DM CoT can carry multiple <dest> tags, one publish per recipient
        # from cot_parser's side) destinations *this* delivery is for.
        # Carrying it explicitly, rather than re-deriving it by re-parsing
        # <dest> out of cot_xml on the inbound side, is what keeps a
        # multi-recipient DM's other remote recipients from all being
        # collapsed onto whichever <dest> happens to parse first.
        with self._recently_sent_dms_lock:
            self._recently_sent_dms[uid] = time.monotonic()

        now_millis = int(time.time() * 1000)
        geo = fig_pb2.GeoEvent(
            uid=uid,
            sendTime=now_millis,
            startTime=now_millis,
            staleTime=now_millis,
            other=_DM_MARKER + routing_key + "\x00" + cot_xml,
        )
        groups = list(tokens) + [ROUTED_MARKER]
        self._outbound_queue.put(fig_pb2.FederatedEvent(event=geo, federateGroups=groups))
        logger.info(f"FEDHUB outbound: queued DM from uid={uid} to '{routing_key}'")

    # -- per-user routing (raven/fedhub_routing.py) --------------------------

    def invalidate_routing_caches(self):
        """Drops the cached user routes, the partner-id lookup's freshness (server ids learnt
        so far are kept) and the local group list, so the next event reads them afresh. Called
        when the web API says the routes changed (fedhub_bridge_control.notify_routes_changed)."""
        with self._routing_lock:
            self._routing_cache("_routes_by_uid").clear()
            self._routing_cache("_partner_ids")["at"] = None
            self._local_groups_at = 0.0

    def _routing_cache(self, name):
        """One of the routing caches (a dict), made on first use. Call with _routing_lock held."""
        cache = self.__dict__.get(name)
        if cache is None:
            cache = self.__dict__[name] = {}
        return cache

    def _routing_log_due(self, key):
        """Whether a routing message keyed ``key`` is due (at most every _ROUTING_LOG_SECONDS)."""
        now = time.monotonic()
        with self._routing_lock:
            logged = self._routing_cache("_routing_logged")
            if now - logged.get(key, -_ROUTING_LOG_SECONDS) < _ROUTING_LOG_SECONDS:
                return False
            if len(logged) > _ROUTES_CACHE_MAX:
                logged.clear()
            logged[key] = now
            return True

    def _query_routed_partner_ids(self, uid, user_id):
        """The partner ids user ``user_id`` is routed to, if it owns EUD ``uid`` (euds.user_id
        -> federation_user_routes). ``user_id`` is the account the event was published as,
        which only a TLS-authenticated connection (or a logged-in web user) has: a device that
        merely claims the uid -- a plain-TCP client, or a relay keeping a radio's owner --
        doesn't make its events that owner's. Plain SQL: the daemon doesn't import every
        model (see the imports at the top)."""
        from sqlalchemy import text

        with self.context:
            try:
                rows = db.session.execute(
                    text(
                        "SELECT DISTINCT r.partner_id FROM euds e "
                        "JOIN federation_user_routes r ON r.user_id = e.user_id "
                        "WHERE e.uid = :uid AND e.user_id = :user_id ORDER BY r.partner_id"
                    ),
                    {"uid": uid, "user_id": user_id},
                ).scalars().all()
            except Exception:
                db.session.rollback()
                raise
        return list(rows)

    def _route_tokens(self, uid, user_id=None):
        """The route tokens to add to an outbound event from EUD ``uid`` published as account
        ``user_id``: one per partner that user is routed to; none means the event isn't sent.
        No ``user_id`` (an unauthenticated connection, a node or federated event) is never
        sent. Cached for _ROUTES_CACHE_SECONDS per (uid, user). A failed lookup is logged and
        the last good answer is used only while it's under _ROUTING_STALE_SECONDS old, else
        none (the user's events are held back)."""
        if not user_id or isinstance(user_id, bool):
            return []
        key = (uid, user_id)
        now = time.monotonic()
        with self._routing_lock:
            cached = self._routing_cache("_routes_by_uid").get(key)
        if cached is not None and now - cached[0] < _ROUTES_CACHE_SECONDS:
            return cached[1]
        try:
            tokens = list(dict.fromkeys(route_token(p) for p in self._query_routed_partner_ids(uid, user_id)))
        except Exception as e:  # noqa: BLE001 -- fail closed, but keep the bridge running
            if self._routing_log_due("routes_lookup"):
                logger.error(f"FEDHUB outbound: couldn't read the user routes (not sending what can't be checked): {e}")
            # The cache keeps the time of the last successful read: never refreshed here
            if cached is not None and now - cached[0] < _ROUTING_STALE_SECONDS:
                return cached[1]
            return []
        with self._routing_lock:
            cache = self._routing_cache("_routes_by_uid")
            if len(cache) > _ROUTES_CACHE_MAX:
                cache.clear()
            cache[key] = (now, tokens)
        return tokens

    def _fetch_partner_ids_by_server(self):
        """``(own hub id, {remoteServerId: partner id})`` from the hub's live state, like
        fedhub_names.names_from_hub but keyed to the partner ids routes are stored under.
        Raises on any hub failure."""
        from raven import fedhub_partners as fp

        request = fedhub_names.request_fn(self._cfg)
        config = fedhub_names._get(request, "/getBrokerConfig") or {}
        known = fedhub_names._get(request, "/getKnownCaGroups") or []
        policy = fedhub_names._get(request, "/getActivePolicy", missing_ok=True) or {}
        connections = fedhub_names._get(request, "/getActiveConnections") or []
        own = fp.own_ca(known)
        partners, _, _ = fp.build_partners(
            policy if isinstance(policy.get("policy"), dict) else {},
            own["uid"] if own else None, known, connections, {}, None,
        )
        by_server = {}
        for partner in partners:
            for conn in partner.get("connections") or []:
                server_id = conn.get("remoteServerId")
                if server_id and partner.get("id"):
                    by_server[server_id] = partner["id"]
        return config.get("id") or None, by_server

    def _partner_ids_by_server(self, force=False):
        """_fetch_partner_ids_by_server, cached. Server ids learnt once are kept. ``force``
        (an unknown provenance id: a partner that just reconnected has a new full id) asks the
        hub again before the cache is stale, but at most every _PARTNER_IDS_MIN_REFRESH_SECONDS."""
        now = time.monotonic()
        with self._routing_lock:
            state = self._routing_cache("_partner_ids")
            at, ok = state.get("at"), state.get("ok", False)
            ttl = _PARTNER_IDS_CACHE_SECONDS if ok else _PARTNER_IDS_FAILURE_SECONDS
            if force:
                ttl = min(ttl, _PARTNER_IDS_MIN_REFRESH_SECONDS)
            if at is not None and now - at < ttl:
                return state.get("own_hub_id"), dict(state.get("by_server") or {})
            # Claim the refresh so the other threads keep using what's there meanwhile
            state["at"] = now
        try:
            own_hub_id, by_server = self._fetch_partner_ids_by_server()
            ok = True
        except Exception as e:  # noqa: BLE001 -- hub down: events just can't be attributed
            if self._routing_log_due("partner_ids"):
                logger.warning(f"FEDHUB inbound: couldn't ask the hub which partner is which: {e}")
            own_hub_id, by_server, ok = None, {}, False
        with self._routing_lock:
            state = self._routing_cache("_partner_ids")
            known = dict(state.get("by_server") or {})
            known.update(by_server)
            if len(known) > _ROUTES_CACHE_MAX:
                known = by_server
            state.update(at=now, ok=ok, by_server=known, own_hub_id=own_hub_id or state.get("own_hub_id"))
            return state["own_hub_id"], dict(known)

    @staticmethod
    def _partners_named(ids, by_server, own_hub_id):
        """``(partner ids, unknown ids)`` for provenance ``ids``: exact remoteServerId matches
        only (unlike fedhub_names.lookup, no matching on the server_base: a made-up id with a
        routed partner's base mustn't count as that partner). Our own hub's ids are neither."""
        partners, unknown = set(), []
        for provenance_id in ids:
            if fedhub_names.is_own_hub(provenance_id, own_hub_id):
                continue
            partner_id = by_server.get(provenance_id)
            if partner_id:
                partners.add(partner_id)
            else:
                unknown.append(provenance_id)
        return partners, unknown

    def _source_partner(self, federated_event, route_groups=()):
        """The id of the partner an inbound event came from (one of its provenance ids is
        exactly the remoteServerId of that partner's connection), or None.

        Provenance is set by the senders (the hub only adds its own id; nothing on the gRPC
        stream says which connection an event came in on), so it's checked strictly: when the
        ids name more than one partner the event is dropped (None) rather than handed to one of
        them -- otherwise partner B could put routed partner A's id in its provenance and have
        its events delivered to A's routed users. An id the cached ids don't know makes the
        bridge ask the hub again (rate limited), which picks up a partner that reconnected
        with a new full id. ``route_groups`` is unused (kept for callers)."""
        ids = [p.federationServerId for p in federated_event.federateProvenance if p.federationServerId]
        if not ids:
            return None
        own_hub_id, by_server = self._partner_ids_by_server()
        partners, unknown = self._partners_named(ids, by_server, own_hub_id)
        if unknown:
            own_hub_id, by_server = self._partner_ids_by_server(force=True)
            partners, unknown = self._partners_named(ids, by_server, own_hub_id)
        if len(partners) > 1:
            if self._routing_log_due(("ambiguous", tuple(sorted(partners)))):
                logger.warning(
                    "FEDHUB inbound: an event's provenance names several partners ({}); "
                    "dropping it".format(", ".join(sorted(partners)))
                )
            return None
        return next(iter(partners), None)

    def _route_groups(self):
        """Names of the route groups on this server (partners with routed users), or None if
        the local groups couldn't be read."""
        local = self._local_group_names()
        if local is None:
            return None
        return {name for name in local if is_partner_token(name)}

    def _inbound_route(self, federated_event):
        """For an inbound event: ``(partner id or None, its route group or None)``. The event
        may be delivered only when there's a route group: anything else (no routes here, the
        local groups or the hub unreadable, a partner that can't be identified or has no
        routed users) means drop it. Only asks the hub when this server has route groups."""
        route_groups = self._route_groups()
        if not route_groups:
            if route_groups is None and self._routing_log_due("inbound_groups_unreadable"):
                logger.warning("FEDHUB inbound: couldn't read the local groups; dropping federated events")
            return None, None
        try:
            partner_id = self._source_partner(federated_event, route_groups)
        except Exception as e:  # noqa: BLE001 -- can't tell: drop, keep the bridge running
            logger.error(f"FEDHUB inbound: couldn't work out the sending partner: {e}")
            partner_id = None
        if partner_id is None:
            ids = sorted(p.federationServerId for p in federated_event.federateProvenance)
            if self._routing_log_due(("unattributed", tuple(ids))):
                logger.warning(
                    "FEDHUB inbound: can't tell which partner sent an event (provenance {}); "
                    "dropping it".format(ids)
                )
            return None, None
        token = route_token(partner_id)
        if token not in route_groups:
            if self._routing_log_due(("unrouted", partner_id)):
                logger.info(
                    f"FEDHUB inbound: dropping events from partner {partner_id}: no users are routed to it"
                )
            return partner_id, None
        return partner_id, token

    def _query_recipient_routed(self, partner_id, recipient):
        """The uid of the local device ``recipient`` names (its uid, else its callsign) if that
        device's user is routed to ``partner_id``, else None. The DM then goes to that uid's
        ``dms`` key, never the callsign's: several connected devices can share a callsign (and
        its queue), and only the device the callsign resolves to here was checked."""
        from sqlalchemy import text

        with self.context:
            try:
                device = db.session.execute(
                    text("SELECT uid, user_id FROM euds WHERE uid = :key"), {"key": recipient}
                ).first()
                if device is None:
                    device = db.session.execute(
                        text("SELECT uid, user_id FROM euds WHERE callsign = :key"), {"key": recipient}
                    ).first()
                if device is None or not device[1]:
                    return None
                row = db.session.execute(
                    text(
                        "SELECT 1 FROM federation_user_routes "
                        "WHERE partner_id = :partner AND user_id = :user_id LIMIT 1"
                    ),
                    {"partner": partner_id, "user_id": device[1]},
                ).first()
            except Exception:
                db.session.rollback()
                raise
        return device[0] if row is not None else None

    def _server_event_generator(self, generation=None):
        # One generator per ServerEventStream call. After a call ends (a
        # dropped stream, or the watchdog's reconnect), gRPC's request thread
        # can still be blocked in get() on the old generator and would swallow
        # the next event. So a generator from an older call stops, handing
        # any event it just took to the queue for the current call.
        while generation is None or generation == self._stream_generation:
            try:
                item = self._outbound_queue.get(timeout=1)
            except queue.Empty:
                continue
            if generation is not None and generation != self._stream_generation:
                self._outbound_queue.put(item)
                return
            yield item

    def _server_event_loop(self):
        # Federation Hub's own ServerEventStream handler (confirmed by
        # reading its source: tak.server.federation.hub.broker.
        # FederationHubBrokerService) sends its Subscription response and
        # then never closes the response stream, and separately its
        # SendOneEvent handler never responds at all -- so a Python client
        # waiting on either call to "complete" hangs until its own deadline
        # no matter what. What actually works: keep this call open
        # indefinitely with an infinite generator; the server processes each
        # event via onNext as it arrives regardless of whether the RPC
        # itself ever formally completes. Confirmed by broker byte counters
        # moving on a real event with the call still open.
        while True:
            try:
                self._stream_generation += 1
                self._stub.ServerEventStream(self._server_event_generator(self._stream_generation))
                logger.info("Federation Hub outbound stream ended -- reconnecting in 5s")
            except grpc.RpcError as e:
                logger.warning(
                    f"Federation Hub outbound stream dropped: {e.code()} {e.details()} -- reconnecting in 5s"
                )
            except BaseException:
                logger.error(traceback.format_exc())
            time.sleep(5)

    # -- inbound: Federation Hub -> local group ------------------------------

    def _grpc_loop(self):
        subscription = fig_pb2.Subscription(
            identity=fig_pb2.Identity(
                name=self.self_uid,
                uid=self.self_uid,
                description="C4Raven Federation Hub bridge",
            ),
            filter="",
        )
        inbound_conn = None
        inbound_channel = None
        while True:
            try:
                if inbound_conn is None or inbound_conn.is_closed:
                    inbound_conn = self._build_inbound_publish_connection()
                    inbound_channel = inbound_conn.channel()
                for federated_event in self._stub.ClientEventStream(subscription):
                    self._handle_federated_event(federated_event, inbound_channel)
            except grpc.RpcError as e:
                if e.code() == grpc.StatusCode.DEADLINE_EXCEEDED:
                    # The hub ends every stream after its clientTimeoutTime (an hour, set by
                    # c4raven-updater's fedhub.sh): routine, so reconnect at once and quietly
                    logger.info("Federation Hub event stream reached the hub's time limit -- reconnecting")
                    time.sleep(0.5)
                    continue
                logger.warning(
                    f"Federation Hub event stream dropped: {e.code()} {e.details()} -- reconnecting in 5s"
                )
            except BaseException:
                logger.error(traceback.format_exc())
            time.sleep(5)

    def _build_inbound_publish_connection(self):
        cfg = self.context.app.config
        credentials = pika.PlainCredentials(
            cfg.get("RAVEN_RABBITMQ_USERNAME"), cfg.get("RAVEN_RABBITMQ_PASSWORD")
        )
        return pika.BlockingConnection(
            pika.ConnectionParameters(
                host=cfg.get("RAVEN_RABBITMQ_SERVER_ADDRESS"),
                credentials=credentials,
                heartbeat=0,
            )
        )

    def _handle_federated_event(self, federated_event: fig_pb2.FederatedEvent, inbound_channel):
        if not federated_event.HasField("event"):
            return  # metadata-only frame (provenance/hop-limit announcements etc.)

        geo = federated_event.event
        if geo.uid == self.self_uid:
            return

        # Federation Hub echoes a server's own outbound traffic back to it
        # along with everyone else's, and a partner server can hand it back
        # too -- geo.uid == self.self_uid only catches the daemon's own
        # synthetic identity, not a real local device's uid. Without this, a
        # local device's own position/DM traffic gets treated as newly-arrived
        # federated traffic: the device is listed as federated from the
        # partner once it disconnects here, and it ends up in
        # _known_remote_members, which makes _dm_outbound_loop bind the local
        # device's own uid/callsign on the `dms` exchange, so a same-server DM
        # between two local users gets needlessly (and sometimes duplicately)
        # round-tripped through the hub.
        #
        # "Does a local EUD exist for this uid" is the wrong test: the same
        # physical device can be enrolled on two servers, and its newer
        # events from the other one are real. What we ourselves handed the
        # hub is the echo signal (see _RoundTripLog).
        if geo.other.startswith(_DM_MARKER):
            with self._recently_sent_dms_lock:
                sent_at = self._recently_sent_dms.pop(geo.uid, None)
            if sent_at is not None and (time.monotonic() - sent_at) < _LOOPBACK_GUARD_SECONDS:
                return
        elif self._sent.seen(geo):
            return

        # Users routing: only a partner with routed users here shares anything with this
        # server, and only with them. Anything else -- no routes, a partner that can't be
        # identified, one with no routed users -- is dropped here, before it's stored, shown
        # on the map, made an EUD or added to the DM roster.
        partner_id, route_group = self._inbound_route(federated_event)
        if not route_group:
            return

        with self._known_remote_members_lock:
            known = self._known_remote_members.get(geo.uid, "")
            resolved_callsign = geo.screenName or self._extract_callsign_from_other(geo.other) or known
            self._known_remote_members[geo.uid] = resolved_callsign

        if geo.other.startswith(_DM_MARKER):
            self._handle_federated_dm(geo, inbound_channel, federated_event, route=(partner_id, route_group))
            return

        provenance_id = self._provenance_id(federated_event) or "unknown-federate"
        # Only a device's own SA (or its t-x-d-d) makes it an EUD. Markers,
        # shapes, casevacs and chat a federated user shares have their own
        # uids; registering those as EUDs put them on the EUDs page and the
        # map as users, each with its own fed-<callsign> account. Those go
        # in as sent by the device that made them (their <link
        # relation="p-p">) when it's a known EUD here, else as server-sent
        # (RAVEN_NODE_ID, which cot_parser stores with no sender).
        creator = self._known_creator_uid(geo) if geo.type == "t-x-d-d" else None
        if creator:
            # A server's "went offline" notice (send_disconnect_cot, TAK Server's too) has a
            # random uid of its own and names the device in its <link relation="p-p">. Send it
            # as that device's, so cot_parser marks the device Disconnected straight away
            # instead of it showing Connected until the 3-minute stale check.
            sender_uid = creator
        elif geo.type == "t-x-d-d" and _names_another_device(geo):
            # Such a notice about a device that isn't an EUD here: nothing to mark offline.
            # Sent as the server's (stored with no sender) so its random uid doesn't fail the
            # cot.sender_uid foreign key and get the event rejected.
            sender_uid = self.context.app.config.get("RAVEN_NODE_ID")
        elif _is_device_event(geo):
            self._ensure_federated_eud(geo, provenance_id, resolved_callsign)
            sender_uid = geo.uid
        else:
            sender_uid = self._known_creator_uid(geo) or self.context.app.config.get("RAVEN_NODE_ID")

        # Delivered to the partner's route group only, so just its routed users get its data,
        # whatever groups it named (federateGroups is set by the sender, and the names are
        # never mapped onto local groups). route_group also makes cot_parser keep a <dest>
        # addressed event (a TAK Server partner's direct chat) to that group's members, and
        # federated_from tells it this came in over federation (it drops such an event
        # without a route group, and keeps the device's EUD row live, see
        # update_federated_eud there).
        body = {
            "uid": sender_uid,
            "cot": geoevent_to_cot_xml(geo),
            "user_id": self.federate_user_id,
            "target_groups": [route_group],
            "target_groups_rejected": False,
            "federated_from": provenance_id,
            "route_group": route_group,
        }
        message = json.dumps(body)

        self._injected.remember(geo)

        self._publish_to_cot_parser(message, inbound_channel)

    def _local_group_names(self):
        """Names of the groups that exist on this server, cached for
        _LOCAL_GROUPS_CACHE_SECONDS. None if they couldn't be read: after a failed read the last
        good answer is used only while it's under _ROUTING_STALE_SECONDS old (_local_groups_at
        is the time of the last successful read and is never refreshed on a failure), then
        None, so inbound events are dropped."""
        now = time.monotonic()
        cached = getattr(self, "_local_groups", None)
        age = now - getattr(self, "_local_groups_at", 0.0)
        if cached is not None and age < _LOCAL_GROUPS_CACHE_SECONDS:
            return cached
        try:
            with self.context:
                names = set(db.session.execute(db.select(Group.name)).scalars().all())
            self._local_groups = names
            self._local_groups_at = now
            return names
        except Exception as e:  # noqa: BLE001 -- never let the lookup stop federation
            if self._routing_log_due("local_groups"):
                logger.error(f"FEDHUB inbound: couldn't read the local groups: {e}")
            try:
                with self.context:
                    db.session.rollback()
            except Exception:  # noqa: BLE001
                pass
            if cached is not None and age < _ROUTING_STALE_SECONDS:
                return cached
            return None

    def _provenance_id(self, federated_event):
        # The hub keeps provenance in a set, so [0] is arbitrary: with a partner hub in
        # the path it is often our own hub's id, which says nothing about where the
        # device is. Prefer the first id that isn't our hub's (see raven.fedhub_names),
        # which is the partner's own full id and names it on the EUDs page.
        ids = [p.federationServerId for p in federated_event.federateProvenance]
        if len(ids) < 2:
            return ids[0] if ids else None
        try:
            with self.context:
                own_hub_id = fedhub_names.own_hub_id()
        except Exception:  # noqa: BLE001 -- never let the lookup stop federation
            own_hub_id = None
        return fedhub_names.pick_provenance(ids, own_hub_id)

    def _handle_federated_dm(self, geo: fig_pb2.GeoEvent, inbound_channel, federated_event=None, route=None):
        # Unlike a position/contact event, a direct message doesn't get
        # injected as a new local CoT -- it goes straight to the `dms`
        # exchange with the recipient's own uid/callsign as the routing
        # key, exactly like a same-server DM does, so it lands on their
        # real EudHandler connection instead of being (mis)treated as a
        # broadcast update from a device that doesn't exist here. Reuses
        # _grpc_loop's own inbound_channel rather than opening a fresh
        # RabbitMQ connection per message.
        routing_key, _, raw_xml = geo.other[len(_DM_MARKER) :].partition("\x00")
        if not routing_key or not raw_xml:
            logger.warning(f"FEDHUB inbound DM: malformed envelope for uid={geo.uid}, dropping")
            return
        # Only from a partner with routed users here, and only to its routed users. ``route``:
        # (partner id, route group) as _handle_federated_event already worked it out.
        if route is None:
            route = self._inbound_route(federated_event) if federated_event is not None else (None, None)
        partner_id, route_group = route
        if not route_group:
            logger.info(f"FEDHUB inbound: dropped DM from uid={geo.uid} to '{routing_key}': no routed partner")
            return
        try:
            recipient_uid = self._query_recipient_routed(partner_id, routing_key)
        except Exception as e:  # noqa: BLE001 -- can't tell: hold it back
            logger.error(f"FEDHUB inbound DM: couldn't read the user routes, dropping: {e}")
            return
        if not recipient_uid:
            logger.info(
                f"FEDHUB inbound: dropped DM from uid={geo.uid} to '{routing_key}': "
                f"not routed to partner {partner_id}"
            )
            return
        message = json.dumps({"uid": geo.uid, "cot": raw_xml})
        # To the checked device's uid key, not a callsign another device may share
        inbound_channel.basic_publish(exchange="dms", routing_key=recipient_uid, body=message)
        logger.info(f"FEDHUB inbound: delivered DM from uid={geo.uid} to '{routing_key}' ({recipient_uid})")

    def _known_creator_uid(self, geo: fig_pb2.GeoEvent) -> str | None:
        """The uid in the event's <link relation="p-p"> (the device that made
        it) if that device is an EUD here, else None."""
        if not geo.other:
            return None
        try:
            link = BeautifulSoup(geo.other, "xml").find("link", attrs={"relation": "p-p"})
        except Exception:
            return None
        if not link or not link.get("uid") or link["uid"] == geo.uid:
            return None
        with self.context:
            from raven.models.EUD import EUD

            found = db.session.execute(
                db.session.query(EUD.uid).filter_by(uid=link["uid"])
            ).first()
        return link["uid"] if found else None

    @staticmethod
    def _extract_callsign_from_other(other: str) -> str:
        # Not every inbound GeoEvent carries screenName -- a bare position
        # ping often doesn't re-announce <contact> at all -- but `other`
        # (the peer's raw <detail> block, round-tripped verbatim per
        # geoevent_to_cot_xml) sometimes still has it even then.
        if not other:
            return ""
        try:
            contact = BeautifulSoup(other, "xml").find("contact")
            if contact and contact.has_attr("callsign"):
                return contact["callsign"]
        except Exception:
            pass
        return ""

    def _ensure_federated_eud(self, geo: fig_pb2.GeoEvent, provenance_id: str, resolved_callsign: str = ""):
        # cot_parser's `cot` table has a foreign key requiring sender_uid to
        # already exist in `euds` -- a genuinely remote federated device was
        # never locally enrolled, so without this row every federated event
        # gets rejected with a ForeignKeyViolation before it ever reaches the
        # map or the groups exchange. federated_from marks it as not a real
        # local enrollment, for the UI to render distinctly.
        with self.context:
            from raven.models.EUD import EUD

            existing = db.session.execute(db.session.query(EUD).filter_by(uid=geo.uid)).first()
            if existing:
                existing = existing[0]
                changed = False
                # The very first event for a uid sometimes arrives with no
                # callsign anywhere on it -- a bare t-x-d-d "went offline"
                # notice, for instance, never carries one -- so it gets
                # created with the raw uid as a placeholder (see below) and
                # no user account at all (see below). Once a later event
                # supplies a real callsign, backfill it here.
                if resolved_callsign and existing.callsign == geo.uid:
                    existing.callsign = resolved_callsign
                    changed = True
                # Separately: a user account can be missing even when the
                # callsign is already fine -- _ensure_federated_user can
                # fail (a transient error, a name collision) independently
                # of the EUD row itself succeeding. Retry it here using
                # whatever callsign is on record, not just on the
                # placeholder-callsign path above, so it isn't stuck missing
                # forever just because the callsign was never the problem.
                if not existing.user_id and existing.callsign != geo.uid:
                    existing.user_id = self._ensure_federated_user(existing.callsign)
                    changed = True
                if changed:
                    try:
                        db.session.commit()
                    except BaseException:
                        db.session.rollback()
                    else:
                        self._rename_placeholder_federated_user(
                            existing.user_id, geo.uid, existing.callsign
                        )
                return

            # No callsign anywhere on this uid's first-ever event. When
            # that event is itself a t-x-d-d "went offline" notice, there's
            # no identity to remember and never will be -- skip creating a
            # row for it entirely instead of leaving a permanent
            # uid-as-callsign placeholder in the EUDs table forever.
            # cot_parser tolerates the missing row fine for this uid:
            # insert_cot swallows the resulting IntegrityError, and the
            # t-x-d-d handler just no-ops when it finds no existing EUD. (A server's notice
            # about another device is sent as the server's instead, see _handle_federated_event.)
            if not resolved_callsign and geo.type == "t-x-d-d":
                return

            # Still no callsign, but this is a real position/contact event
            # -- so register the EUD (cot_parser's FK still needs the row)
            # but skip creating a "fed-<uid>"-named user account for it. If
            # it turns out to be a real device after all, the backfill above
            # creates the account once we actually learn its callsign.
            callsign = resolved_callsign or geo.uid
            user_id = self._ensure_federated_user(resolved_callsign) if resolved_callsign else None
            eud = EUD(uid=geo.uid, callsign=callsign, federated_from=provenance_id, user_id=user_id)
            db.session.add(eud)
            try:
                db.session.commit()
            except BaseException:
                db.session.rollback()
                # Most likely the unique callsign collided with a local
                # device's -- still register the uid so cot_parser accepts
                # it, just without a friendly callsign.
                eud = EUD(uid=geo.uid, federated_from=provenance_id, user_id=user_id)
                db.session.add(eud)
                try:
                    db.session.commit()
                except BaseException:
                    db.session.rollback()
                    logger.error(traceback.format_exc())

    @staticmethod
    def _base_username_for_callsign(callsign: str) -> str:
        # callsign comes verbatim from a remote federate -- never trust it
        # into a username unsanitized.
        import bleach

        clean_callsign = bleach.clean(callsign, tags=[], strip=True).strip()[:64] if callsign else ""
        return f"fed-{clean_callsign}" if clean_callsign else "fed-user"

    def _ensure_federated_user(self, callsign: str) -> int | None:
        # A GroupUser row (what the Groups tab's "add member" actually
        # writes) is keyed by user_id, not by EUD -- so without a real User
        # row here, a federated device could never be added to any group
        # beyond the one it was federated in through. This account is never
        # meant to be logged into: active=False blocks it at the login form
        # regardless of the unusable random password, and it exists purely
        # so the device has a user_id to hang group memberships off of, the
        # same as any locally-enrolled EUD's owner does.
        import secrets

        from flask_security import hash_password

        from raven.models.user import User

        base_username = self._base_username_for_callsign(callsign)
        username = base_username
        suffix = 1
        while db.session.execute(db.session.query(User).filter_by(username=username)).first():
            suffix += 1
            username = f"{base_username}-{suffix}"

        try:
            user = self.context.app.security.datastore.create_user(
                username=username,
                password=hash_password(secrets.token_urlsafe(32)),
                active=False,
            )
            db.session.commit()
            return user.id
        except BaseException:
            db.session.rollback()
            logger.error(traceback.format_exc())
            return None

    def _rename_placeholder_federated_user(self, user_id: int | None, old_uid: str, callsign: str):
        # Mirrors the EUD.callsign backfill above: the account was created
        # with the raw uid as its username (via _ensure_federated_user, since
        # that's all _ensure_federated_eud had to give it at the time) --
        # once a real callsign is known, rename it to match so the Groups
        # member picker (and the Users page with "Show federated accounts"
        # on) doesn't show a wall of "fed-<uid>"-looking accounts forever.
        if not user_id:
            return
        with self.context:
            from raven.models.user import User

            user = db.session.execute(db.session.query(User).filter_by(id=user_id)).first()
            if not user:
                return
            user = user[0]

            # Only rename accounts still on their uid-derived placeholder --
            # never touch one that's since been given a real name some other
            # way (a prior heal, an admin edit).
            placeholder_base = self._base_username_for_callsign(old_uid)
            if user.username != placeholder_base and not user.username.startswith(f"{placeholder_base}-"):
                return

            new_base = self._base_username_for_callsign(callsign)
            new_username = new_base
            suffix = 1
            while (
                new_username != user.username
                and db.session.execute(
                    db.session.query(User).filter_by(username=new_username)
                ).first()
            ):
                suffix += 1
                new_username = f"{new_base}-{suffix}"

            if new_username == user.username:
                return

            user.username = new_username
            try:
                db.session.commit()
            except BaseException:
                db.session.rollback()
                logger.error(traceback.format_exc())

    def _publish_to_cot_parser(self, message: str, channel):
        # Feeding cot_parser (rather than publishing to `groups` ourselves)
        # gets federated CoT the same treatment as any EUD's own traffic:
        # persisted, fanned out to the web map's socketio events, and
        # published to `groups` under the federate account's own memberships.
        channel.basic_publish(exchange="cot_parser", routing_key="cot_parser", body=message)


_BRIDGE_LOG_LAYOUT = "%(asctime)s %(levelname)-8s fedhub_bridge pid=%(process)d %(module)s:%(lineno)d %(funcName)s | %(message)s"


def _bridge_log_handlers(app):
    """Console (only when attached to a terminal) plus the rotating fedhub_bridge.log."""
    log_dir = os.path.join(app.config.get("RAVEN_DATA_FOLDER"), "logs")
    os.makedirs(log_dir, exist_ok=True)
    rotating = TimedRotatingFileHandler(
        os.path.join(log_dir, "fedhub_bridge.log"),
        when=app.config.get("RAVEN_LOG_ROTATE_WHEN"),
        interval=app.config.get("RAVEN_LOG_ROTATE_INTERVAL"),
        backupCount=app.config.get("RAVEN_BACKUP_COUNT"),
    )
    rotating.setFormatter(logging.Formatter(_BRIDGE_LOG_LAYOUT))
    handlers = [rotating]

    if sys.stdout.isatty():
        import colorlog

        console = colorlog.StreamHandler()
        console.setFormatter(
            colorlog.ColoredFormatter("%(log_color)s" + _BRIDGE_LOG_LAYOUT, datefmt="%Y-%m-%d %H:%M:%S %Z")
        )
        handlers.insert(0, console)
    return handlers


def setup_logging(app):
    logger.setLevel(logging.DEBUG if app.config.get("DEBUG") else logging.INFO)
    for handler in _bridge_log_handlers(app):
        logger.addHandler(handler)


def create_app():
    app = Flask(__name__)
    app.config.from_object(DefaultConfig)

    config_path = os.path.join(app.config.get("RAVEN_DATA_FOLDER"), "config.yml")
    if os.path.exists(config_path):
        app.config.from_file(config_path, load=yaml.safe_load)

    setup_logging(app)
    db.init_app(app)

    # raven.models.user.User mixes in Flask-Security's FsUserMixin, which
    # resolves its own relationships against FsModels.db at class-definition
    # time -- has to happen before that module is ever imported (here, via
    # FigFederateClient's own `from raven.models.user import User`).
    import sqlalchemy.exc
    from flask_security.models import fsqla

    try:
        fsqla.FsModels.set_db_info(db)
    except sqlalchemy.exc.InvalidRequestError:
        pass

    from raven.models.role import Role
    from raven.models.user import User

    # Full Security() init (not just set_db_info) -- hash_password() (used
    # by _ensure_federated_user) reads its hashing scheme from config that
    # only this registers, and blows up with a bare datastore otherwise.
    # This daemon never serves HTTP, so the login views/blueprints it adds
    # just sit unused; mirrors raven.app's own Security() call so a
    # federated-placeholder account hashes exactly like a real one.
    import flask_wtf
    from flask_security import Security, SQLAlchemyUserDatastore

    from raven.forms.SiteAccessLoginForm import SiteAccessLoginForm
    from raven.models.WebAuthn import WebAuthn
    from raven.no_email import NoEmailMailUtil, apply_no_email_settings
    from raven.PasswordValidator import PasswordValidator
    from raven.UsernameValidator import UsernameValidator

    flask_wtf.CSRFProtect(app)
    user_datastore = SQLAlchemyUserDatastore(db, User, Role, WebAuthn)
    apply_no_email_settings(app.config)
    app.security = Security(
        app,
        user_datastore,
        mail_util_cls=NoEmailMailUtil,
        password_util_cls=PasswordValidator,
        username_util_cls=UsernameValidator,
        login_form=SiteAccessLoginForm,
    )

    # This process resolves every relationship on its own (Mission.contents -> "MissionContent",
    # ...), so every model must be imported, not just the ones named above
    from raven.models import import_all_models

    import_all_models()

    return app


def main():
    app = create_app()

    # Lets an admin restart the bridge from the Federation Hub page (see
    # raven/fedhub_bridge_control.py). Started even when federation is off,
    # so a restart there picks up federation once it's been enabled.
    from raven import fedhub_bridge_control

    threading.Thread(
        target=fedhub_bridge_control.run_control_loop,
        args=(app.config,),
        name="fedhub-control",
        daemon=True,
    ).start()

    from raven.fedhub_settings import bridge_configured

    if not bridge_configured(app.config):
        logger.info("Federation Hub bridge disabled (federation off or no hub address set up)")
        # Idle forever rather than exiting -- keeps the systemd unit in a
        # stable "running" state instead of flapping through restarts.
        while True:
            time.sleep(3600)

    client = FigFederateClient(app.app_context())
    fedhub_bridge_control.on_routes_changed(client.invalidate_routing_caches)
    client.start()
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
