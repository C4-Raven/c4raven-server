"""Server-initiated probes for the Network page (raven/blueprints/raven_api/radio_api.py).

* ICMP echo to a device's stored address (euds.last_ip, never an address from a request), over
  an unprivileged datagram ICMP socket (SOCK_DGRAM + IPPROTO_ICMP / IPPROTO_ICMPV6; Linux allows
  it for groups in net.ipv4.ping_group_range). Under gevent's monkey-patched sockets the waits
  are cooperative, so a probe never blocks the web server's event loop. When the socket can't be
  opened the API answers 503 icmp_unavailable.
* TAK ping: an RPC over RabbitMQ. The request goes on the eud_control exchange to the connection
  holding the device (the device itself, or its gateway for a relayed device); the EudHandler
  process sends the device a t-x-c-t, waits up to 10 s and answers on a temporary exclusive reply
  queue (see the "tak_ping" action in raven/eud_handler/EudHandler.py).
* Rate limits, in process (the web server is one gevent process): one probe per device per
  15 s, and at most 10 probes per 10 s overall.
* "Ping all" jobs: one gevent greenlet per job, devices one at a time, at least 1 s apart,
  cancellable; kept for 10 minutes after they finish.
"""

import json
import math
import socket
import struct
import threading
import time
import uuid
from datetime import UTC, datetime

from raven.extensions import logger

# --------------------------------------------------------------------------------- rate limits

DEVICE_INTERVAL_S = 15
GLOBAL_LIMIT = 10
GLOBAL_WINDOW_S = 10


class RateLimiter:
    """One probe per key per ``device_interval`` s and ``global_limit`` probes per
    ``global_window`` s. ``reserve`` checks and records in one step (no yield in between), so two
    concurrent requests can't both pass."""

    def __init__(self, device_interval=DEVICE_INTERVAL_S, global_limit=GLOBAL_LIMIT, global_window=GLOBAL_WINDOW_S):
        self.device_interval = device_interval
        self.global_limit = global_limit
        self.global_window = global_window
        self._lock = threading.Lock()
        self._last = {}
        self._recent = []

    def reset(self):
        with self._lock:
            self._last.clear()
            self._recent.clear()

    def reserve(self, key, now=None):
        """None when a probe of ``key`` may go now (and it is recorded), else the whole seconds
        to wait (at least 1)."""
        now = time.monotonic() if now is None else now
        with self._lock:
            self._recent = [t for t in self._recent if now - t < self.global_window]
            for k in [k for k, t in self._last.items() if now - t >= self.device_interval]:
                del self._last[k]
            waits = []
            last = self._last.get(key)
            if last is not None:
                waits.append(self.device_interval - (now - last))
            if len(self._recent) >= self.global_limit:
                waits.append(self.global_window - (now - self._recent[0]))
            if waits:
                return max(1, math.ceil(max(waits)))
            self._last[key] = now
            self._recent.append(now)
            return None


limiter = RateLimiter()

# --------------------------------------------------------------------------------------- ICMP

ICMP_COUNT = 3
ICMP_INTERVAL_S = 1.0
ICMP_TIMEOUT_S = 2.0
_PAYLOAD = b"raven-radio-ping"

_icmp_state = {}


class IcmpUnavailable(Exception):
    """The unprivileged ICMP socket can't be opened (ping_group_range, a sandbox...)."""


def _open_icmp(family):
    proto = socket.IPPROTO_ICMP if family == socket.AF_INET else socket.IPPROTO_ICMPV6
    try:
        return socket.socket(family, socket.SOCK_DGRAM, proto)
    except OSError as e:
        raise IcmpUnavailable(str(e)) from e


def icmp_available(family=socket.AF_INET):
    """Whether an unprivileged ICMP socket opens (tried once per address family, then cached)."""
    if family not in _icmp_state:
        try:
            _open_icmp(family).close()
            _icmp_state[family] = True
        except IcmpUnavailable as e:
            logger.warning(f"Network page: ICMP ping is unavailable ({e}); check net.ipv4.ping_group_range")
            _icmp_state[family] = False
    return _icmp_state[family]


def _checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def _echo_request(family, seq):
    kind = 8 if family == socket.AF_INET else 128
    # The kernel replaces the identifier with the socket's own and fills the checksum for
    # ICMPv6; the IPv4 checksum is computed here as well, harmlessly
    header = struct.pack("!BBHHH", kind, 0, 0, 0, seq) + _PAYLOAD
    return struct.pack("!BBHHH", kind, 0, _checksum(header), 0, seq) + _PAYLOAD


def _is_reply(family, data, seq):
    if len(data) < 8:
        return False
    kind, _code, _sum, _ident, reply_seq = struct.unpack("!BBHHH", data[:8])
    return kind == (0 if family == socket.AF_INET else 129) and reply_seq == seq


def icmp_target(ip):
    """The ip_address to ping for a stored euds.last_ip, or None when it isn't one that may be
    pinged (not an address, unspecified, multicast or broadcast)."""
    from raven import radio_link

    address = radio_link.parse_address(ip)
    if address is None or address.is_unspecified or address.is_multicast:
        return None
    if address.version == 4 and str(address) == "255.255.255.255":
        return None
    return address


def icmp_ping(address, count=ICMP_COUNT, interval=ICMP_INTERVAL_S, timeout=ICMP_TIMEOUT_S):
    """Sends ``count`` echo requests to ``address`` (an ip_address from icmp_target), ``interval``
    s apart, waiting up to ``timeout`` s for each reply. {"outcome": "reply"|"no_reply",
    "rtt_ms": average round trip of the replies or None, "sent", "lost"}. Raises IcmpUnavailable."""
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    target = str(address)
    sock = _open_icmp(family)
    rtts = []
    try:
        for seq in range(1, count + 1):
            if seq > 1:
                time.sleep(interval)
            started = time.monotonic()
            try:
                sock.sendto(_echo_request(family, seq), (target, 0))
            except OSError as e:
                logger.debug(f"Network page: ICMP send to {target} failed: {e}")
                continue
            deadline = started + timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    data, source = sock.recvfrom(1024)
                except TimeoutError:
                    break
                except OSError as e:
                    logger.debug(f"Network page: ICMP receive from {target} failed: {e}")
                    break
                if source and str(source[0]).split("%", 1)[0] != target:
                    continue
                if _is_reply(family, data, seq):
                    rtts.append((time.monotonic() - started) * 1000)
                    break
    finally:
        sock.close()
    return {
        "outcome": "reply" if rtts else "no_reply",
        "rtt_ms": round(sum(rtts) / len(rtts)) if rtts else None,
        "sent": count,
        "lost": count - len(rtts),
    }


# ----------------------------------------------------------------------------------- RabbitMQ

CONTROL_EXCHANGE = "eud_control"
NETWORKS_ROUTING_KEY = "__radio_networks__"
TAK_PING_REPLY_WAIT_S = 12
CONTROL_TTL_MS = "15000"
TAK_OUTCOMES = ("pong", "traffic", "none")


class Offline(Exception):
    """No live connection took the message (unroutable on eud_control)."""


class BrokerUnavailable(Exception):
    """RabbitMQ couldn't be reached or refused the message."""


def _rabbit_connection(app):
    import pika

    credentials = pika.PlainCredentials(
        app.config.get("RAVEN_RABBITMQ_USERNAME"), app.config.get("RAVEN_RABBITMQ_PASSWORD")
    )
    return pika.BlockingConnection(
        pika.ConnectionParameters(
            host=app.config.get("RAVEN_RABBITMQ_SERVER_ADDRESS"),
            credentials=credentials,
            connection_attempts=1,
            socket_timeout=5,
            blocked_connection_timeout=5,
        )
    )


def _close(connection):
    try:
        connection.close()
    except Exception as e:  # noqa: BLE001
        logger.debug(f"Network page: closing the RabbitMQ connection failed: {e}")


def _publish(channel, routing_key, body, mandatory):
    import pika

    try:
        channel.basic_publish(
            exchange=CONTROL_EXCHANGE,
            routing_key=routing_key,
            body=json.dumps(body),
            properties=pika.BasicProperties(expiration=CONTROL_TTL_MS),
            mandatory=mandatory,
        )
    except pika.exceptions.UnroutableError as e:
        raise Offline() from e
    except pika.exceptions.NackError as e:
        raise BrokerUnavailable("the broker refused the message") from e


def publish_control(app, routing_key, body, mandatory=True):
    """Publishes ``body`` on eud_control with publisher confirms. ``mandatory``: raises Offline
    when no connection's control queue is bound to ``routing_key``. Raises BrokerUnavailable when
    RabbitMQ can't be reached."""
    import pika

    try:
        connection = _rabbit_connection(app)
    except pika.exceptions.AMQPError as e:
        raise BrokerUnavailable(str(e) or type(e).__name__) from e
    try:
        channel = connection.channel()
        # Must match the declaration everywhere else or the broker refuses it (406)
        channel.exchange_declare(CONTROL_EXCHANGE, durable=True, exchange_type="direct")
        channel.confirm_delivery()
        _publish(channel, routing_key, body, mandatory)
    except pika.exceptions.AMQPError as e:
        raise BrokerUnavailable(str(e) or type(e).__name__) from e
    finally:
        _close(connection)


def announce_networks_changed(app):
    """Tells every streaming handler to reload the radio networks now (they also reload every
    15 s, so a failure here is only logged)."""
    try:
        publish_control(app, NETWORKS_ROUTING_KEY, {"action": "radio_networks_changed"}, mandatory=False)
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Network page: couldn't announce the network change to the handlers: {e}")


def _utc_iso(dt=None):
    dt = dt or datetime.now(UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _clean_tak_reply(reply, ping_id):
    """The handler's reply, checked: anything malformed reads as no answer."""
    if not isinstance(reply, dict) or reply.get("ping_id") != ping_id:
        return None
    outcome = reply.get("outcome")
    if outcome not in TAK_OUTCOMES:
        return None
    rtt = reply.get("rtt_ms")
    if outcome == "pong":
        if isinstance(rtt, bool) or not isinstance(rtt, (int, float)) or not 0 <= rtt <= 60000:
            return None
        rtt = round(rtt)
    else:
        rtt = None
    return {"outcome": outcome, "rtt_ms": rtt}


def tak_ping(app, connection_uid, target_uid):
    """Asks the connection of ``connection_uid`` to TAK-ping (for ``target_uid``) and waits for
    the answer. {"outcome": "pong"|"traffic"|"none", "rtt_ms"}. Raises Offline when no live
    connection holds ``connection_uid``, BrokerUnavailable when RabbitMQ can't be used."""
    import pika

    ping_id = uuid.uuid4().hex
    try:
        connection = _rabbit_connection(app)
    except pika.exceptions.AMQPError as e:
        raise BrokerUnavailable(str(e) or type(e).__name__) from e
    try:
        channel = connection.channel()
        channel.exchange_declare(CONTROL_EXCHANGE, durable=True, exchange_type="direct")
        reply_queue = channel.queue_declare(queue="", exclusive=True, auto_delete=True).method.queue
        channel.confirm_delivery()
        _publish(
            channel,
            connection_uid,
            {
                "action": "tak_ping",
                "uid": connection_uid,
                "target": target_uid,
                "ping_id": ping_id,
                "reply_to": reply_queue,
            },
            mandatory=True,
        )
        deadline = time.monotonic() + TAK_PING_REPLY_WAIT_S
        result = None
        while result is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            method, _props, body = next(
                channel.consume(reply_queue, auto_ack=True, inactivity_timeout=remaining)
            )
            if method is None:
                break
            try:
                result = _clean_tak_reply(json.loads(body), ping_id)
            except ValueError:
                result = None
        try:
            channel.cancel()
        except Exception as e:  # noqa: BLE001
            logger.debug(f"Network page: cancelling the reply consumer failed: {e}")
        return result or {"outcome": "none", "rtt_ms": None}
    except pika.exceptions.AMQPError as e:
        raise BrokerUnavailable(str(e) or type(e).__name__) from e
    finally:
        _close(connection)


# --------------------------------------------------------------------------------------- jobs

JOB_KEEP_S = 600
JOB_GAP_S = 1.0

_jobs = {}
_jobs_lock = threading.Lock()


class Job:
    """A "ping all" run over one network's devices."""

    def __init__(self, network_id, devices, skipped, actor):
        self.id = uuid.uuid4().hex
        self.network_id = network_id
        self.devices = devices  # [{"uid", "callsign", ...}] in order
        self.skipped = skipped
        self.actor = actor
        self.done = 0
        self.current = None
        self.results = []
        self.finished = False
        self.cancelled = False
        self.finished_at = None
        self.cancel_event = threading.Event()
        self.greenlet = None

    def to_json(self, hide_ips=False):
        results = []
        for result in self.results:
            result = dict(result)
            if hide_ips:
                result["target_ip"] = None
            results.append(result)
        return {
            "job_id": self.id,
            "network_id": self.network_id,
            "total": len(self.devices),
            "done": self.done,
            "current": dict(self.current) if self.current else None,
            "results": results,
            "skipped": self.skipped,
            "finished": self.finished,
            "cancelled": self.cancelled,
        }


class Busy(Exception):
    def __init__(self, job):
        super().__init__(job.id)
        self.job = job


def _expire_jobs(now=None):
    now = time.monotonic() if now is None else now
    for job_id in [j.id for j in _jobs.values() if j.finished and now - j.finished_at > JOB_KEEP_S]:
        del _jobs[job_id]


def get_job(job_id):
    with _jobs_lock:
        _expire_jobs()
        return _jobs.get(job_id)


def cancel_job(job_id):
    job = get_job(job_id)
    if job is not None and not job.finished:
        job.cancelled = True
        job.cancel_event.set()
    return job


def _wait_for_slot(job, key):
    """Waits (cancellably) until the rate limits let a probe of ``key`` go; False if cancelled."""
    while not job.cancel_event.is_set():
        wait = limiter.reserve(key)
        if wait is None:
            return True
        job.cancel_event.wait(min(wait, 1))
    return False


def _run_job(job, probe):
    try:
        for device in job.devices:
            if job.cancel_event.is_set():
                break
            job.current = {"uid": device["uid"], "callsign": device.get("callsign")}
            if not _wait_for_slot(job, device["uid"]):
                break
            try:
                result = probe(device, job)
            except Exception as e:  # noqa: BLE001
                logger.error(f"Network page: ping of {device['uid']} failed: {e}")
                result = {"method": "tak", "outcome": "none", "ok": False, "rtt_ms": None, "sent": 1,
                          "lost": 1, "at": _utc_iso(), "measured_via": None, "target_ip": None, "error": "failed"}
            job.results.append({"uid": device["uid"], "callsign": device.get("callsign"), **result})
            job.done += 1
            if job.done < len(job.devices) and job.cancel_event.wait(JOB_GAP_S):
                break
    finally:
        job.current = None
        job.cancelled = job.cancel_event.is_set()
        job.finished = True
        job.finished_at = time.monotonic()


def start_job(network_id, devices, skipped, actor, probe):
    """Starts a "ping all" over ``devices`` as a greenlet; ``probe(device, job)`` returns the
    ping fields of one device. Raises Busy when a job for ``network_id`` is still running."""
    import gevent

    with _jobs_lock:
        _expire_jobs()
        for job in _jobs.values():
            if job.network_id == network_id and not job.finished:
                raise Busy(job)
        job = Job(network_id, devices, skipped, actor)
        _jobs[job.id] = job
    job.greenlet = gevent.spawn(_run_job, job, probe)
    return job


def reset():
    """Forgets every rate-limit slot, job and the ICMP check (tests)."""
    limiter.reset()
    _icmp_state.clear()
    with _jobs_lock:
        for job in _jobs.values():
            job.cancel_event.set()
        _jobs.clear()


def utc_iso(dt=None):
    return _utc_iso(dt)


__all__ = [
    "BrokerUnavailable",
    "Busy",
    "IcmpUnavailable",
    "Offline",
    "announce_networks_changed",
    "cancel_job",
    "get_job",
    "icmp_available",
    "icmp_ping",
    "icmp_target",
    "limiter",
    "publish_control",
    "reset",
    "start_job",
    "tak_ping",
    "utc_iso",
]
