"""TAK Server's video connection list (what EUDs see under Video), and Raven's own MediaMTX
streams published into it.

TAK endpoints (VideoConnectionManagerV2, mounted under /Marti/api, verified with javap against
5.8-RELEASE69):
  GET    /video?protocol=              VideoCollections {"videoConnections": [VideoConnection]}
  POST   /video?group=...              body: VideoCollections
  GET    /video/{uid}                  VideoConnection
  PUT    /video/{uid}                  body: VideoConnection
  DELETE /video/{uid}
VideoConnection: id, uid, active, alias, thumbnail, classification, feeds: [FeedV2]
FeedV2: uuid, active, alias, url, order, macAddress, roverPort, ignoreEmbeddedKLV, source,
networkTimeout, bufferTime, rtspReliable, thumbnail, classification, latitude, longitude, fov,
heading, range, width, height, bitrate.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from raven.extensions import logger
from raven.tak.client import TakApiError, get_client
from raven.tak.endpoints import public_host, seg

BASE = "/Marti/api/video"


def list_connections() -> list[dict]:
    body = get_client().json("GET", BASE)
    if isinstance(body, dict) and "data" in body and "videoConnections" not in body:
        body = body["data"]
    if isinstance(body, dict):
        body = body.get("videoConnections")
    return [c for c in body or [] if isinstance(c, dict)]


def add_connection(connection: dict, groups: list[str] | None = None) -> None:
    params = [("group", g) for g in groups or []] or None
    get_client().post(BASE, params=params, json={"videoConnections": [connection]})


def delete_connection(uid: str) -> None:
    get_client().delete(f"{BASE}/{seg(uid)}")


# --------------------------------------------------------------------------------------------
# Raven streams -> TAK
# --------------------------------------------------------------------------------------------


def stream_url(stream) -> str:
    """Where an EUD plays one of Raven's MediaMTX streams."""
    return f"rtsp://{public_host()}:{stream.port or 8554}/{stream.path}"


def stream_connection(stream) -> dict:
    alias = stream.alias or stream.path
    url = stream_url(stream)
    feed = {
        "uuid": stream.uid,
        "active": True,
        "alias": alias,
        "url": url,
        "order": 0,
        "source": "Raven",
        "networkTimeout": str(stream.network_timeout or 10000),
        "bufferTime": str(stream.buffer_time) if stream.buffer_time else "-1",
        "rtspReliable": str(stream.rtsp_reliable if stream.rtsp_reliable is not None else 1),
        "ignoreEmbeddedKLV": "true" if stream.ignore_embedded_klv else "false",
        "roverPort": str(stream.rover_port) if stream.rover_port is not None else "-1",
    }
    return {"uid": stream.uid, "active": True, "alias": alias, "thumbnail": "", "classification": "", "feeds": [feed]}


def _urls(connection: dict) -> set[str]:
    return {f.get("url") for f in connection.get("feeds") or [] if isinstance(f, dict) and f.get("url")}


def matches(connection: dict, stream) -> bool:
    """Whether a TAK connection is the published copy of a Raven stream (by uid, or by URL when
    TAK gave it a uid of its own)."""
    if stream.uid and connection.get("uid") == stream.uid:
        return True
    return stream_url(stream) in _urls(connection)


def publish(stream, connections: list[dict] | None = None) -> bool:
    """Adds a Raven stream to TAK's list unless it is there already. Never raises."""
    try:
        if connections is None:
            connections = list_connections()
        if any(matches(c, stream) for c in connections):
            return False
        add_connection(stream_connection(stream))
        return True
    except TakApiError as e:
        logger.warning(f"Could not publish video stream {stream.path} to TAK Server: {e}")
        return False


def unpublish(stream) -> None:
    """Removes a Raven stream's copies from TAK's list. Never raises."""
    try:
        for connection in list_connections():
            if matches(connection, stream) and connection.get("uid"):
                delete_connection(connection["uid"])
    except TakApiError as e:
        logger.warning(f"Could not remove video stream {stream.path} from TAK Server: {e}")


# --------------------------------------------------------------------------------------------
# TAK -> Raven shapes
# --------------------------------------------------------------------------------------------


def to_raven(connection: dict, admin: bool) -> dict:
    """One TAK connection in the shape of VideoStream.to_json(), with origin "tak"."""
    from raven.models.VideoStream import redact_source_url

    feeds = [f for f in connection.get("feeds") or [] if isinstance(f, dict)]
    feed = sorted(feeds, key=lambda f: f.get("order") or 0)[0] if feeds else {}
    url = feed.get("url") or ""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        parts, port = urlsplit(""), None
    scheme = (parts.scheme or "").lower()
    shown = url if admin else redact_source_url(url)
    return {
        "path": connection.get("uid") or feed.get("uuid") or "",
        "protocol": scheme or None,
        "port": port,
        "network_timeout": feed.get("networkTimeout"),
        "uid": connection.get("uid"),
        "buffer_time": feed.get("bufferTime"),
        "rover_port": feed.get("roverPort"),
        "rtsp_reliable": feed.get("rtspReliable"),
        "ignore_embedded_klv": str(feed.get("ignoreEmbeddedKLV")).lower() == "true",
        "alias": connection.get("alias") or feed.get("alias"),
        "preferred_mac_address": feed.get("macAddress"),
        "preferred_interface_address": None,
        "username": None,
        "ready": bool(connection.get("active", True)),
        "source": shown or None,
        "record": False,
        "rtsp_link": shown if scheme in ("rtsp", "rtsps") else "",
        "webrtc_link": "",
        "hls_link": shown if ".m3u8" in url else "",
        "thumbnail": connection.get("thumbnail") or feed.get("thumbnail") or "",
        "classification": connection.get("classification") or feed.get("classification") or "",
        "origin": "tak",
    }


# --------------------------------------------------------------------------------------------
# Raven API handlers
# --------------------------------------------------------------------------------------------


def api_list():
    """/api/video_streams in TAK mode: Raven's streams (published into TAK's list as needed)
    followed by TAK's other video connections."""
    from flask import request
    from flask_security import current_user

    from raven.blueprints.raven_api.api import search
    from raven.extensions import db
    from raven.models.VideoStream import VideoStream
    from raven.tak.responses import paginate_items

    query = db.session.query(VideoStream)
    for field in ("username", "protocol", "path", "uid"):
        query = search(query, VideoStream, field)
    streams = query.all()
    rows = [dict(s.to_json(), origin="raven") for s in streams]

    try:
        connections = list_connections()
        reachable = True
    except TakApiError as e:
        logger.warning(f"Could not read TAK Server's video list: {e}")
        connections, reachable = [], False

    if reachable:
        all_streams = db.session.query(VideoStream).all()
        for stream in all_streams:
            publish(stream, connections)
        admin = current_user.has_role("administrator")
        filtered = any(request.args.get(f) for f in ("username", "protocol", "path", "uid"))
        for connection in connections:
            if any(matches(connection, s) for s in all_streams):
                continue
            row = to_raven(connection, admin)
            if filtered and not all(
                str(row.get(f) or "") == request.args.get(f)
                for f in ("username", "protocol", "path", "uid")
                if request.args.get(f)
            ):
                continue
            rows.append(row)
    return paginate_items(rows)


def api_delete_tak(uid: str):
    """Deletes a TAK-only video connection (admins; capability video.edit)."""
    from flask import jsonify
    from flask_security import current_user

    if not current_user.has_role("administrator"):
        return jsonify({"success": False, "error": "Only an administrator can delete TAK Server videos"}), 403
    if not any(c.get("uid") == uid for c in list_connections()):
        return jsonify({"success": False, "error": f"Path {uid} not found"}), 400
    delete_connection(uid)
    return jsonify({"success": True})
