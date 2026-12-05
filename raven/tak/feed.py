"""raven-tak-feed: Raven's CoT link to TAK Server in TAK Server mode (console script raven_tak_feed).

In TAK mode Raven runs no CoT listeners of its own (no eud_handler). This service takes their place:

* It keeps one TLS streaming connection to TAK (RAVEN_TAK_FEED_HOST:RAVEN_TAK_FEED_PORT, normally
  127.0.0.1:8089) with the Raven admin certificate. TAK gives admin certificates every group
  (CoreConfig <auth x509assignAdminAllGroups="true">, the default), so this one connection sees
  the traffic of every group. It stays on TAK's XML streaming protocol: TAK offers protobuf with
  a t-x-takp-v announcement, which a client only gets by asking (t-x-takp-q), and Raven's
  parser wants XML anyway.
* Every event received from TAK is published to RabbitMQ exactly the way EudHandler publishes
  what a device sends (exchange "firehose" {"uid", "cot"} and "cot_parser" {"uid", "cot",
  "user_id"}), so cot_parser stores the map, chat, CASEVACs, ... unchanged. The AMQP header
  raven_source=tak marks them; the feed never sends an event it received from TAK back to TAK.
* What Raven routes to devices (the "groups" exchange, {group}.OUT, and the "dms" exchange,
  routing key uid or callsign) is consumed from the queue "tak_feed" and written to TAK with
  explicit <marti><dest .../></marti> addressing: dms by uid/callsign, groups as one <dest uid>
  per connected client that receives that group (TAK's own OUT membership). An admin connection's
  plain broadcast would reach every group, so nothing is ever sent without a <marti> dest.
  "__ANON__.OUT" (traffic Raven couldn't tie to a group) goes to TAK's __ANON__ members plus the
  groups in RAVEN_TAK_FEED_ANON_GROUPS; when Raven itself sent it (uid RAVEN_NODE_ID: web map
  markers, CASEVACs, deletes of old data) it goes to every connected client, like a TAK admin's.
* Connected devices come from TAK's /Marti/api/subscriptions/all, read every
  RAVEN_TAK_FEED_POLL_SECONDS: the euds rows go Connected / Disconnected the way EudHandler sets
  them, the web map is told, and queued Remote Clear commands and offline direct chat are
  delivered to devices that are connected. The euds table is only a cache for the map, chat and
  Remote Clear: TAK's subscriptions stay the source of truth for who is connected, and the feed
  never sets euds.user_id (TAK owns the device-to-user link).
* $RAVEN_DATA_FOLDER/tak/feed-status.json says whether the TAK link is up (read_status()).

"missions.*" traffic is not forwarded: TAK owns missions and sends its own mission notifications.
"""

from __future__ import annotations

import base64
import collections
import json
import logging
import os
import queue
import random
import signal
import socket
import ssl
import sys
import tempfile
import threading
import time
import traceback
import uuid
from datetime import datetime, timedelta, timezone
from logging.handlers import TimedRotatingFileHandler

import bleach
from lxml import etree
from sqlalchemy import select, update

from raven.extensions import db, logger
from raven.functions import datetime_from_iso8601_string, iso8601_string_from_datetime

STATUS_FILE = "feed-status.json"
FEED_QUEUE = "tak_feed"
SOURCE_HEADER = "raven_source"
SOURCE_TAK = "tak"
SUBSCRIPTIONS_PATH = "/Marti/api/subscriptions/all"
ANON_GROUP = "__ANON__"
# The tak_feed queue only holds what TAK couldn't be sent yet; keep it small and short-lived
FEED_QUEUE_ARGUMENTS = {"x-message-ttl": 120_000, "x-max-length": 10_000}

# Must match raven/app.py's _EXCHANGES declarations, or the broker closes the channel (406)
DECLARED_EXCHANGES = (
    ("dms", "direct", True),
    ("cot_parser", "direct", True),
    ("groups", "topic", True),
    ("firehose", "fanout", True),
    ("flask-socketio", "fanout", False),
)

# Control messages TAK consumes itself or that only make sense on one link
PING_TYPE = "t-x-c-t"
PONG_TYPE = "t-x-c-t-r"
PROTOCOL_TYPES = ("t-x-takp-v", "t-x-takp-q", "t-x-takp-r")

# How long an event received from TAK is remembered, to drop it when Raven routes it back
ECHO_SECONDS = 600
ECHO_MAX = 100_000
# Raven's outbound CoT kept while TAK is unreachable, and for how long
PENDING_MAX = 1000
PENDING_SECONDS = 120
# A device's euds row is rewritten from its SA at most this often unless something changed
PRESENCE_WRITE_SECONDS = 60
RX_WRITE_SECONDS = 30
BACKOFF_MAX = 60
# read_status() calls a "connected" file older than this (or 4 ping intervals) stale
STATUS_STALE_MIN = 120

_XML_PARSER = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)
_LOG_FORMAT = "[%(asctime)s] - raven_tak_feed[%(process)d] - %(module)s - %(funcName)s - %(lineno)d - %(levelname)s - %(message)s"


def _group_list(value):
    if not value:
        return set()
    if isinstance(value, str):
        value = value.split(",")
    return {str(name).strip() for name in value if str(name).strip()}


def _utcnow():
    return datetime.now(timezone.utc)


def _iso(value):
    return iso8601_string_from_datetime(value) if value else None


def parse_event(text):
    """The <event> element of a CoT string/bytes, or None."""
    if isinstance(text, str):
        text = text.encode("utf-8")
    try:
        element = etree.fromstring(text, _XML_PARSER)
    except (etree.XMLSyntaxError, ValueError):
        return None
    return element if element.tag == "event" else None


def fingerprint(event):
    return (event.get("uid"), event.get("type"), event.get("time"), event.get("stale"))


def sender_uid(event):
    """The device an event comes from, which EudHandler knows from its connection: the event's
    own uid for a device's SA, the chat sender for GeoChat, the p-p link (creator) for map items,
    the device a TAK disconnect (t-x-d-d) is about. None lets cot_parser use the event uid."""
    uid = event.get("uid")
    detail = event.find("detail")
    if detail is None:
        return uid
    link = detail.find("link")
    if event.get("type") == "t-x-d-d":
        return link.get("uid") if link is not None and link.get("uid") else uid
    if detail.find("takv") is not None:
        return uid
    chatgrp = detail.find("__chat/chatgrp")
    if chatgrp is not None and chatgrp.get("uid0"):
        return chatgrp.get("uid0")
    for link in detail.findall("link"):
        if link.get("relation") == "p-p" and link.get("uid"):
            return link.get("uid")
    return uid


def with_marti_dests(event, dests):
    """The event as XML addressed to dests [(attribute, value), ...] with a <marti> element
    replacing any it had."""
    event = etree.fromstring(etree.tostring(event), _XML_PARSER)
    detail = event.find("detail")
    if detail is None:
        detail = etree.SubElement(event, "detail")
    for old in detail.findall("marti"):
        detail.remove(old)
    marti = etree.SubElement(detail, "marti")
    for attribute, value in dests:
        etree.SubElement(marti, "dest", {attribute: value})
    return etree.tostring(event, encoding="unicode")


def build_ping(uid):
    now = _utcnow()
    return (
        f'<event version="2.0" uid="{uid}-ping" type="{PING_TYPE}" how="h-g-i-g-o" time="{_iso(now)}" '
        f'start="{_iso(now)}" stale="{_iso(now + timedelta(seconds=20))}">'
        '<point lat="0.0" lon="0.0" hae="0.0" ce="9999999.0" le="9999999.0"/><detail/></event>'
    )


def own_uids(node_id):
    """The client uids TAK lists for the feed's own connection (its pings carry node_id-ping);
    an EUD list built from TAK's subscriptions should leave them out."""
    node_id = node_id or "raven"
    return {node_id, f"{node_id}-ping"}


def eud_update_body(data):
    """The web map's EUD update in Flask-SocketIO message queue format (as EudHandler sends)."""
    return json.dumps(
        {
            "method": "emit",
            "event": "eud",
            "data": data,
            "namespace": "/socket.io",
            "room": None,
            "skip_sid": None,
            "callback": None,
            "binary": False,
            "host_id": uuid.uuid4().hex,
        },
        default=str,
    )


# ---------------------------------------------------------------------------------- status file


def status_path(app=None):
    if app is None:
        from flask import current_app

        app = current_app
    return os.path.join(app.config.get("RAVEN_DATA_FOLDER"), "tak", STATUS_FILE)


def write_status(path, connected, since=None, error=None):
    """Writes the feed status atomically (temp file + rename)."""
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    data = {"connected": bool(connected), "since": since, "error": error, "updated": _iso(_utcnow())}
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".feed-status.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return data


def read_status(app=None):
    """{"connected", "since", "error", "updated"} from the status file; a "not running" answer
    when the feed never wrote one. app defaults to current_app."""
    if app is None:
        from flask import current_app

        app = current_app
    try:
        with open(status_path(app), encoding="utf-8") as f:
            data = json.load(f)
        status = {key: data.get(key) for key in ("connected", "since", "error", "updated")}
    except (OSError, ValueError):
        return {"connected": False, "since": None, "error": "raven-tak-feed has not reported yet", "updated": None}
    if status["connected"]:
        # A connected feed rewrites the file every ping interval; an old one means it died
        limit = max(STATUS_STALE_MIN, 4 * float(app.config.get("RAVEN_TAK_FEED_PING_SECONDS", 30)))
        age = None
        if isinstance(status["updated"], str):
            try:
                age = (_utcnow() - datetime_from_iso8601_string(status["updated"])).total_seconds()
            except ValueError:
                pass
        if age is None or age > limit:
            status["connected"] = False
            status["error"] = "raven-tak-feed stopped reporting"
    return status


# --------------------------------------------------------------------------------------- RabbitMQ


class RabbitBroker(threading.Thread):
    """Owns the feed's pika connection (pika isn't thread safe): publishes what other threads
    queue, keeps the "tak_feed" queue bound and consuming, reconnects with backoff. Pending
    publishes and the dms bindings survive a reconnect."""

    def __init__(self, app, on_outbound):
        super().__init__(name="tak_feed_rabbit", daemon=True)
        self.app = app
        self.on_outbound = on_outbound
        self._publishes = queue.Queue(maxsize=10000)
        self._binds = queue.Queue()
        self._wanted = set()
        self._wanted_lock = threading.Lock()
        self._stop_event = threading.Event()
        self.connected = threading.Event()

    def publish(self, exchange, routing_key, body, headers=None):
        try:
            self._publishes.put_nowait((exchange, routing_key, body, headers))
        except queue.Full:
            logger.warning(f"RabbitMQ backlog full, dropped a message for {exchange}")

    def bind_dm(self, key):
        if not key:
            return
        with self._wanted_lock:
            if key in self._wanted:
                return
            self._wanted.add(key)
        self._binds.put(key)

    def stop(self):
        self._stop_event.set()

    def run(self):
        import pika

        backoff = 1
        while not self._stop_event.is_set():
            connection = None
            try:
                c = self.app.config
                connection = pika.BlockingConnection(
                    pika.ConnectionParameters(
                        host=c.get("RAVEN_RABBITMQ_SERVER_ADDRESS"),
                        credentials=pika.PlainCredentials(
                            c.get("RAVEN_RABBITMQ_USERNAME"), c.get("RAVEN_RABBITMQ_PASSWORD")
                        ),
                        heartbeat=60,
                    )
                )
                channel = connection.channel()
                self._declare(channel)
                logger.info("RabbitMQ connected, consuming tak_feed")
                self.connected.set()
                backoff = 1
                while not self._stop_event.is_set():
                    connection.process_data_events(time_limit=0.2)
                    self._drain(channel, pika)
            except Exception as e:
                self.connected.clear()
                logger.error(f"RabbitMQ link failed: {e}; retrying in {backoff}s")
                logger.debug(traceback.format_exc())
            finally:
                self.connected.clear()
                if connection is not None and connection.is_open:
                    try:
                        connection.close()
                    except Exception:
                        pass
            self._stop_event.wait(backoff)
            backoff = min(backoff * 2, BACKOFF_MAX)

    def _declare(self, channel):
        for name, kind, durable in DECLARED_EXCHANGES:
            channel.exchange_declare(exchange=name, exchange_type=kind, durable=durable)
        # As cot_parser declares it, so nothing published before cot_parser starts is lost
        channel.queue_declare(queue="cot_parser")
        channel.queue_bind(queue="cot_parser", exchange="cot_parser", routing_key="cot_parser")
        channel.queue_declare(queue=FEED_QUEUE, arguments=FEED_QUEUE_ARGUMENTS)
        # Any group name, dots included
        channel.queue_bind(queue=FEED_QUEUE, exchange="groups", routing_key="#.OUT")
        with self._wanted_lock:
            keys = list(self._wanted)
        for key in keys:
            channel.queue_bind(queue=FEED_QUEUE, exchange="dms", routing_key=key)
        channel.basic_consume(queue=FEED_QUEUE, on_message_callback=self._on_message, auto_ack=True)

    def _drain(self, channel, pika):
        while True:
            try:
                key = self._binds.get_nowait()
            except queue.Empty:
                break
            channel.queue_bind(queue=FEED_QUEUE, exchange="dms", routing_key=key)
        ttl = self.app.config.get("RAVEN_RABBITMQ_TTL")
        for _ in range(1000):
            try:
                exchange, routing_key, body, headers = self._publishes.get_nowait()
            except queue.Empty:
                break
            properties = pika.BasicProperties(expiration=str(ttl) if ttl else None, headers=headers)
            channel.basic_publish(exchange=exchange, routing_key=routing_key, body=body, properties=properties)

    def _on_message(self, channel, deliver, properties, body):
        try:
            self.on_outbound(deliver.exchange, deliver.routing_key, body)
        except Exception as e:
            logger.error(f"Failed to forward a message to TAK: {e}")
            logger.debug(traceback.format_exc())


# ------------------------------------------------------------------------------------------ feed


class TakFeed:
    """The TAK link, the inbound/outbound translation and the connected-devices poll.

    broker: anything with publish(exchange, routing_key, body, headers) and bind_dm(key)
    (RabbitBroker, or a fake in tests)."""

    def __init__(self, app, broker=None):
        self.app = app
        self.broker = broker
        c = app.config
        self.host = c.get("RAVEN_TAK_FEED_HOST", "127.0.0.1")
        self.port = int(c.get("RAVEN_TAK_FEED_PORT", 8089))
        self.ping_seconds = float(c.get("RAVEN_TAK_FEED_PING_SECONDS", 30))
        self.poll_seconds = float(c.get("RAVEN_TAK_FEED_POLL_SECONDS", 15))
        self.node_id = c.get("RAVEN_NODE_ID") or "raven"
        self.anon_groups = _group_list(c.get("RAVEN_TAK_FEED_ANON_GROUPS"))
        self.status_file = status_path(app)

        self._stop = threading.Event()
        self._poll_now = threading.Event()
        self._sock = None
        self._send_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._pending = collections.deque(maxlen=PENDING_MAX)
        self._echo = collections.OrderedDict()
        self._presence_written = {}
        self._rx_written = {}
        self.since = None
        self.last_error = None
        self.tak_version = None

        # From the last successful poll: uid -> {"callsign", "groups"}; None = never polled
        self.clients = None
        self.callsigns = {}

    # ------------------------------------------------------------------ status

    def _write_status(self, connected, error=None):
        try:
            write_status(self.status_file, connected, self.since if connected else None, error)
        except OSError as e:
            logger.error(f"Couldn't write {self.status_file}: {e}")

    @property
    def connected(self):
        return self._sock is not None

    # ------------------------------------------------------------------ TAK link

    def _ssl_context(self):
        c = self.app.config
        ca = c.get("RAVEN_TAK_CA_CERT")
        context = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
        # TAK's server certificate names its hostname/IP, not always the address used here
        context.check_hostname = False
        # Python 3.13+ is strict by default; TAK CAs made with older OpenSSL lack key identifiers
        context.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        context.load_cert_chain(c.get("RAVEN_TAK_ADMIN_CERT"), c.get("RAVEN_TAK_ADMIN_KEY"))
        return context

    def connect(self):
        raw = socket.create_connection((self.host, self.port), timeout=10)
        try:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            sock = self._ssl_context().wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise
        # Shorter than the ping interval, so silence is noticed between reads
        sock.settimeout(max(0.05, min(1.0, self.ping_seconds / 3)))
        return sock

    def send_raw(self, data):
        """Writes to TAK; False if there is no link or the write failed."""
        sock = self._sock
        if sock is None:
            return False
        if isinstance(data, str):
            data = data.encode("utf-8")
        try:
            with self._send_lock:
                sock.sendall(data)
            return True
        except OSError as e:
            logger.error(f"Write to TAK failed: {e}")
            self._drop_link(sock)
            return False

    def send_cot(self, xml):
        """Sends Raven's CoT to TAK now, or keeps it (bounded) until the link is back."""
        if self.send_raw(xml):
            return True
        self._pending.append((time.monotonic(), xml))
        return False

    def _flush_pending(self):
        cutoff = time.monotonic() - PENDING_SECONDS
        while self._pending:
            queued_at, xml = self._pending.popleft()
            if queued_at < cutoff:
                continue
            if not self.send_raw(xml):
                self._pending.appendleft((queued_at, xml))
                return

    def _drop_link(self, sock):
        with self._state_lock:
            if self._sock is sock:
                self._sock = None
        try:
            sock.close()
        except OSError:
            pass

    def run(self):
        """The TAK link loop: connect, read until the link dies, reconnect with backoff."""
        backoff = 1
        self._write_status(False, "connecting")
        while not self._stop.is_set():
            try:
                sock = self.connect()
            except Exception as e:
                self.last_error = f"Can't connect to TAK at {self.host}:{self.port}: {e}"
                logger.error(f"{self.last_error}; retrying in {backoff}s")
                self._write_status(False, self.last_error)
                self._stop.wait(backoff)
                backoff = min(backoff * 2, BACKOFF_MAX)
                continue

            backoff = 1
            with self._state_lock:
                self._sock = sock
            self.since = _iso(_utcnow())
            self.last_error = None
            logger.info(f"Connected to TAK at {self.host}:{self.port}")
            self._write_status(True)
            self._flush_pending()
            self._poll_now.set()
            try:
                error = self._read_loop(sock)
            except Exception as e:
                error = f"TAK link error: {e}"
                logger.debug(traceback.format_exc())
            self._drop_link(sock)
            if self._stop.is_set():
                break
            self.last_error = error
            logger.warning(f"{error}; reconnecting in {backoff}s")
            self._write_status(False, error)
            self._stop.wait(backoff)
            backoff = min(backoff * 2, BACKOFF_MAX)
        self._write_status(False, "stopped")

    def _read_loop(self, sock):
        import codecs

        from raven.eud_handler.EudHandler import MAX_PENDING_COT_CHARS, _take_messages

        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        pending = ""
        last_rx = last_ping = last_status = time.monotonic()
        while not self._stop.is_set():
            now = time.monotonic()
            if now - last_ping >= self.ping_seconds:
                last_ping = now
                if not self.send_raw(build_ping(self.node_id)):
                    return "TAK link write failed"
            if now - last_rx > 3 * self.ping_seconds:
                return f"Nothing from TAK for {int(now - last_rx)}s"
            if now - last_status >= self.ping_seconds:
                last_status = now
                self._write_status(True)
            if self._sock is not sock:
                return "TAK link closed"
            try:
                data = sock.recv(65536)
            except (socket.timeout, ssl.SSLWantReadError):
                continue
            except OSError as e:
                return f"TAK link read failed: {e}"
            if not data:
                return "TAK closed the connection"
            last_rx = time.monotonic()
            pending += decoder.decode(data)
            messages, pending = _take_messages(pending)
            for text, tag in messages:
                start = text.find("<event")
                if tag == "</event>" and start >= 0:
                    self.handle_inbound(text[start:])
            if len(pending) > MAX_PENDING_COT_CHARS:
                return f"{len(pending)} characters from TAK without a complete event"
        return "stopping"

    def stop(self):
        self._stop.set()
        self._poll_now.set()
        sock = self._sock
        if sock is not None:
            self._drop_link(sock)

    # ------------------------------------------------------------------ inbound

    def _remember(self, event):
        now = time.monotonic()
        echo = self._echo
        with self._state_lock:
            echo[fingerprint(event)] = now
            echo.move_to_end(fingerprint(event))
            while echo and (len(echo) > ECHO_MAX or next(iter(echo.values())) < now - ECHO_SECONDS):
                echo.popitem(last=False)

    def _is_echo(self, event):
        with self._state_lock:
            seen = self._echo.get(fingerprint(event))
        return seen is not None and seen >= time.monotonic() - ECHO_SECONDS

    def handle_inbound(self, cot):
        """One event from TAK: answer/skip control messages, publish the rest like EudHandler."""
        event = parse_event(cot)
        if event is None:
            logger.error("Dropping an unparseable event from TAK")
            return
        event_type = event.get("type") or ""
        if event_type in PROTOCOL_TYPES:
            info = event.find("detail/TakControl/TakServerVersionInfo")
            if info is not None:
                self.tak_version = info.get("serverVersion")
                logger.info(f"TAK Server {self.tak_version}; staying on XML streaming")
            return
        if event_type == PONG_TYPE:
            return
        if event_type == PING_TYPE:
            if event.get("uid") != f"{self.node_id}-ping":
                self.send_raw(etree.tostring(event))
            return

        self._remember(event)
        uid = sender_uid(event)
        if event_type == "t-x-d-d" and uid in (self.clients or {}):
            self._poll_now.set()
        cot = etree.tostring(event, encoding="unicode")
        if self.broker is not None:
            headers = {SOURCE_HEADER: SOURCE_TAK}
            self.broker.publish("firehose", "", json.dumps({"uid": uid, "cot": cot}), headers)
            self.broker.publish(
                "cot_parser", "cot_parser", json.dumps({"uid": uid, "cot": cot, "user_id": None}), headers
            )
        try:
            self._note_device(event, uid)
        except Exception as e:
            logger.error(f"Failed to record device {uid}: {e}")
            logger.debug(traceback.format_exc())

    def _note_device(self, event, uid):
        if not uid or uid == self.node_id:
            return
        now = time.monotonic()
        if event.get("uid") == uid and event.find("detail/takv") is not None and event.find("detail/contact") is not None:
            self._presence(event, uid, now)
        if now - self._rx_written.get(uid, 0) >= RX_WRITE_SECONDS:
            self._rx_written[uid] = now
            from raven import offline_chat

            with self.app.app_context():
                try:
                    offline_chat.record_rx(db.session, uid)
                finally:
                    db.session.remove()

    def _presence(self, event, uid, now):
        """A device's SA: its euds row as EudHandler.parse_device_info writes it."""
        detail = event.find("detail")
        takv = detail.find("takv")
        contact = detail.find("contact")
        group = detail.find("__group")
        fields = {
            "callsign": contact.get("callsign"),
            "device": takv.get("device"),
            "os": takv.get("os"),
            "platform": takv.get("platform"),
            "version": takv.get("version"),
            "phone": contact.get("phone"),
            "team": group.get("name") if group is not None else None,
            "role": group.get("role") if group is not None else None,
        }
        callsign = fields["callsign"]
        if callsign:
            self.callsigns[callsign] = uid
            if self.broker is not None:
                self.broker.bind_dm(callsign)
        if self.broker is not None:
            self.broker.bind_dm(uid)

        clients = self.clients
        if clients is not None and uid not in clients:
            # Not in TAK's last list: just connected (poll soon), or a federated device
            self._poll_now.set()
            connected = False
        else:
            connected = True

        signature = (tuple(sorted((k, v) for k, v in fields.items() if v)), connected)
        last = self._presence_written.get(uid)
        if last and last[1] == signature and now - last[0] < PRESENCE_WRITE_SECONDS:
            return
        self._presence_written[uid] = (now, signature)
        self._update_eud(uid, fields, connected, event.get("start"))

    def _update_eud(self, uid, fields, connected, start=None):
        """Writes a TAK client's euds row; publishes the map update when it changed status."""
        import sqlalchemy.exc

        from raven.eud_handler.EudHandler import EudHandler, _parse_iso8601, _phone_value
        from raven.models.EUD import EUD

        with self.app.app_context():
            try:
                eud, _created = EudHandler.get_or_create_eud(uid)
                announce = _created or (connected and eud.last_status != "Connected")
                values = {}
                for key in ("device", "os", "platform", "version"):
                    if fields.get(key):
                        values[key] = bleach.clean(str(fields[key]))
                if fields.get("phone"):
                    values["phone_number"] = _phone_value(fields["phone"])
                if connected:
                    values["federated_from"] = None
                    values["last_status"] = "Connected"
                    values["last_event_time"] = _parse_iso8601(start) or _utcnow().replace(tzinfo=None)
                if fields.get("team"):
                    team = EudHandler.get_or_create_team(bleach.clean(fields["team"]))
                    values["team_id"] = team.id
                    values["team_role"] = bleach.clean(fields["role"]) if fields.get("role") else None
                if eud.meshtastic_id is None:
                    values["meshtastic_id"] = random.getrandbits(32)
                if not eud.meshtastic_macaddr:
                    values["meshtastic_macaddr"] = base64.b64encode(os.urandom(6)).decode()
                for key, value in values.items():
                    setattr(eud, key, value)
                if fields.get("callsign"):
                    eud.callsign = bleach.clean(fields["callsign"])
                try:
                    db.session.commit()
                except sqlalchemy.exc.IntegrityError:
                    db.session.rollback()
                    logger.warning(f"Callsign {fields.get('callsign')} is used by another device; updating {uid} without it")
                    db.session.execute(update(EUD).where(EUD.uid == uid).values(**values))
                    db.session.commit()
                    eud = db.session.execute(select(EUD).where(EUD.uid == uid)).scalar_one()
                if announce:
                    self._announce(eud)
                return eud.user_id
            except Exception:
                db.session.rollback()
                raise
            finally:
                db.session.remove()

    def _announce(self, eud):
        if self.broker is not None:
            self.broker.publish("flask-socketio", "", eud_update_body(eud.to_json()))

    # ------------------------------------------------------------------ outbound

    def handle_outbound(self, exchange, routing_key, body):
        """A message Raven routed to devices ("groups" {group}.OUT or "dms" uid/callsign)."""
        try:
            message = json.loads(body)
        except (TypeError, ValueError):
            logger.error(f"Dropping a non-JSON message from {exchange}")
            return False
        if not isinstance(message, dict) or message.get("kick") or not message.get("cot"):
            return False
        event = parse_event(message["cot"])
        if event is None:
            logger.error(f"Dropping an unparseable CoT from {exchange} {routing_key}")
            return False
        if self._is_echo(event):
            return False
        if (event.get("type") or "").startswith(PING_TYPE):
            return False

        if exchange == "dms":
            dests = self._dm_dests(routing_key)
        elif exchange == "groups":
            dests = self._group_dests(routing_key, message.get("uid"))
        else:
            return False
        if not dests:
            logger.debug(f"No connected TAK client for {exchange} {routing_key}, not sent")
            return False
        return self.send_cot(with_marti_dests(event, dests))

    def _dm_dests(self, key):
        if not key:
            return []
        clients = self.clients or {}
        if key in clients:
            return [("uid", key)]
        if key in self.callsigns:
            return [("callsign", key)]
        # Unknown here: TAK matches whichever it is
        return [("uid", key), ("callsign", key)]

    def _group_dests(self, routing_key, sender):
        if not routing_key or not routing_key.endswith(".OUT"):
            return []
        group = routing_key[: -len(".OUT")]
        clients = self.clients or {}
        if group == ANON_GROUP:
            if sender == self.node_id:
                return [("uid", uid) for uid in sorted(clients)]
            groups = {ANON_GROUP} | self.anon_groups
        else:
            groups = {group}
        return [
            ("uid", uid) for uid, info in sorted(clients.items()) if groups & info["groups"] and uid != sender
        ]

    # ------------------------------------------------------------------ connected devices

    def poll_once(self):
        """Reads TAK's connected clients and brings the euds rows, dms bindings and queued
        deliveries in line. False if TAK couldn't be asked."""
        from raven.tak.client import TakApiError, get_client

        try:
            with self.app.app_context():
                subscriptions = get_client(self.app).data("GET", SUBSCRIPTIONS_PATH)
        except TakApiError as e:
            logger.warning(f"Couldn't read TAK's connected clients: {e}")
            return False

        current = {}
        for sub in subscriptions or []:
            if not isinstance(sub, dict):
                continue
            uid = sub.get("clientUid")
            if not uid or uid in own_uids(self.node_id):
                continue
            groups = set()
            for g in sub.get("groups") or []:
                if isinstance(g, dict) and g.get("name") and g.get("active", True) is not False:
                    if g.get("direction") in (None, "OUT"):
                        groups.add(g["name"])
                elif isinstance(g, str):
                    groups.add(g)
            current[uid] = {"callsign": sub.get("callsign"), "groups": groups, "sub": sub}

        previous = self.clients
        self.clients = current
        for uid, info in current.items():
            if info["callsign"]:
                self.callsigns[info["callsign"]] = uid
            if self.broker is not None:
                self.broker.bind_dm(uid)
                self.broker.bind_dm(info["callsign"])

        new = [uid for uid in current if previous is None or uid not in previous]
        for uid in new:
            sub = current[uid]["sub"]
            fields = {
                "callsign": sub.get("callsign"),
                "platform": sub.get("takClient"),
                "version": sub.get("takVersion"),
                "team": sub.get("team"),
                "role": sub.get("role"),
            }
            try:
                self._update_eud(uid, fields, True)
                self._presence_written.pop(uid, None)
                logger.info(f"{sub.get('callsign') or uid} connected to TAK")
            except Exception as e:
                logger.error(f"Failed to mark {uid} connected: {e}")
                logger.debug(traceback.format_exc())

        self._mark_connected([uid for uid in current if uid not in new])
        self._mark_disconnected(set(current))
        self._deliver_queued(current, new)
        return True

    def _mark_connected(self, uids):
        """Rows of devices TAK still lists that something else marked Disconnected."""
        if not uids:
            return
        from raven.models.EUD import EUD

        with self.app.app_context():
            try:
                rows = (
                    db.session.execute(select(EUD).where(EUD.uid.in_(uids), EUD.last_status != "Connected"))
                    .scalars()
                    .all()
                )
                for eud in rows:
                    eud.last_status = "Connected"
                    eud.federated_from = None
                    eud.last_event_time = _utcnow().replace(tzinfo=None)
                db.session.commit()
                for eud in rows:
                    self._presence_written.pop(eud.uid, None)
                    self._announce(eud)
            except Exception as e:
                db.session.rollback()
                logger.error(f"Failed to mark devices connected: {e}")
            finally:
                db.session.remove()

    def _mark_disconnected(self, connected_uids):
        from raven.models.EUD import EUD

        with self.app.app_context():
            try:
                rows = (
                    db.session.execute(
                        select(EUD).where(EUD.last_status == "Connected", EUD.federated_from.is_(None))
                    )
                    .scalars()
                    .all()
                )
                gone = [eud for eud in rows if eud.uid not in connected_uids]
                for eud in gone:
                    eud.last_status = "Disconnected"
                    eud.last_event_time = _utcnow().replace(tzinfo=None)
                db.session.commit()
                for eud in gone:
                    self._presence_written.pop(eud.uid, None)
                    logger.info(f"{eud.callsign or eud.uid} is no longer connected to TAK")
                    self._announce(eud)
            except Exception as e:
                db.session.rollback()
                logger.error(f"Failed to mark devices disconnected: {e}")
            finally:
                db.session.remove()

    def _deliver_queued(self, current, new):
        """Queued Remote Clear commands for every connected device, offline chat for devices
        that just connected."""
        if not self.connected or not current:
            return
        from raven import offline_chat, remote_clear
        from raven.models.EUD import EUD
        from raven.models.PendingClearCommand import PendingClearCommand

        with self.app.app_context():
            try:
                rows = (
                    db.session.execute(
                        select(PendingClearCommand).where(
                            PendingClearCommand.delivered_at.is_(None),
                            PendingClearCommand.eud_uid.in_(list(current)),
                        )
                    )
                    .scalars()
                    .all()
                )
                by_uid = collections.defaultdict(list)
                for row in rows:
                    by_uid[row.eud_uid].append(row)
                for uid, commands in by_uid.items():
                    clearmaps = any(bool(row.clearmaps) for row in commands)
                    cot = remote_clear.build_clear_cot(uid, clearmaps=clearmaps, node_id=self.node_id)
                    if not self.send_raw(with_marti_dests(parse_event(cot), [("uid", uid)])):
                        break
                    stamp = _utcnow().replace(tzinfo=None)
                    for row in commands:
                        row.delivered_at = stamp
                    db.session.commit()
                    logger.warning(f"Sent the queued remote clear to {uid} ({len(commands)} request(s))")

                for uid in new:
                    user_id = db.session.execute(select(EUD.user_id).where(EUD.uid == uid)).scalar()

                    def send(data, uid=uid):
                        if not self.send_raw(with_marti_dests(parse_event(data), [("uid", uid)])):
                            raise OSError("TAK link down")

                    count = offline_chat.deliver_pending(db.session, uid, send, user_id=user_id, addressed_only=True)
                    if count:
                        logger.info(f"Delivered {count} offline chat message(s) to {uid}")
            except Exception as e:
                db.session.rollback()
                logger.error(f"Failed to deliver queued messages: {e}")
                logger.debug(traceback.format_exc())
            finally:
                db.session.remove()

    def poll_loop(self):
        while not self._stop.is_set():
            self._poll_now.clear()
            try:
                self.poll_once()
            except Exception as e:
                logger.error(f"Connected clients poll failed: {e}")
                logger.debug(traceback.format_exc())
            self._poll_now.wait(self.poll_seconds)
            # Several triggers in a row (a burst of new SAs) make one extra poll
            self._stop.wait(0.5)


# ------------------------------------------------------------------------------------------ main


def setup_logging(app):
    import colorlog

    level = logging.DEBUG if app.config.get("DEBUG") else logging.INFO
    logger.setLevel(level)
    if sys.stdout.isatty():
        handler = colorlog.StreamHandler()
        handler.setFormatter(colorlog.ColoredFormatter("%(log_color)s" + _LOG_FORMAT, datefmt="%Y-%m-%d %H:%M:%S %Z"))
        logger.addHandler(handler)
    logs = os.path.join(app.config.get("RAVEN_DATA_FOLDER"), "logs")
    os.makedirs(logs, exist_ok=True)
    file_handler = TimedRotatingFileHandler(
        os.path.join(logs, "tak_feed.log"),
        when=app.config.get("RAVEN_LOG_ROTATE_WHEN"),
        interval=app.config.get("RAVEN_LOG_ROTATE_INTERVAL"),
        backupCount=app.config.get("RAVEN_BACKUP_COUNT"),
    )
    file_handler.setFormatter(logging.Formatter(_LOG_FORMAT))
    logger.addHandler(file_handler)


def main():
    from raven.eud_handler.EudHandler import build_flask_app
    from raven.tak import tak_mode

    from raven.models import import_all_models

    app = build_flask_app(__name__, configure_logging=setup_logging)
    if not tak_mode(app):
        logger.error("RAVEN_TAK_SERVER_MODE is off: raven_tak_feed has nothing to do")
        return
    import_all_models()

    feed = TakFeed(app)
    broker = RabbitBroker(app, feed.handle_outbound)
    feed.broker = broker
    broker.start()

    def on_signal(signum, frame):
        logger.info("Shutting down")
        feed.stop()
        broker.stop()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    threading.Thread(target=feed.poll_loop, name="tak_feed_poll", daemon=True).start()
    feed.run()
    broker.join(5)


if __name__ == "__main__":
    main()
