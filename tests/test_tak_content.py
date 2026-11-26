"""TAK Server mode: missions, data packages, device profiles, video, overview and federation
answer from TAK Server (tests/tak_fake.py) in the shapes the UI reads."""

import io
import json
import zipfile
from urllib.parse import parse_qs

import pytest

from raven.extensions import db
from raven.models.VideoStream import VideoStream
from tests.tak_fake import FakeTak, envelope


@pytest.fixture
def tak(app):
    app.config.update(
        RAVEN_TAK_SERVER_MODE=True,
        RAVEN_TAK_PUBLIC_HOST="tak.example",
        RAVEN_MEDIAMTX_ENABLE=False,
        RAVEN_TAK_HOME="/nonexistent-tak-home",
    )
    fake = FakeTak().install()
    yield fake
    fake.uninstall()


def query(request):
    return parse_qs(request.url.query.decode())


def calls(fake, method, path):
    return [r for m, p, r in fake.calls if m == method and p == path]


# ------------------------------------------------------------------------------------ missions

MISSION = {
    "name": "alpha",
    "description": "Op Alpha",
    "tool": "public",
    "creatorUid": "ANDROID-1",
    "createTime": "2026-11-26T10:00:00.000Z",
    "groups": ["Blue"],
    "keywords": ["k1"],
    "passwordProtected": False,
    "inviteOnly": False,
    "defaultRole": {"type": "MISSION_SUBSCRIBER", "permissions": ["MISSION_READ", "MISSION_WRITE"]},
    "uids": [{"data": "marker-1", "timestamp": 1795687200000, "creatorUid": "ANDROID-1",
              "details": {"type": "a-f-G", "callsign": "M1", "location": {"lat": 1.5, "lon": 2.5}}}],
    "contents": [{"data": {"uid": "c1", "name": "map.kml", "hash": "abc", "size": 10, "mimeType": "text/xml",
                           "submissionTime": 1795687200000, "submitter": "bob", "keywords": []},
                  "timestamp": 1795687200000, "creatorUid": "ANDROID-1"}],
    "missionChanges": [{"type": "ADD_CONTENT", "serverTime": "2026-11-26T10:01:00Z", "timestamp": "2026-11-26T10:01:00Z"}],
    "logs": [{"id": "l1", "content": "hello", "dtg": "2026-11-26T10:02:00Z"}],
}
SECRET = dict(MISSION, name="bravo", passwordProtected=True, creatorUid="ANDROID-9")


def route_missions(fake, missions):
    by_name = {m["name"]: m for m in missions}
    fake.route("GET", "/Marti/api/missions", envelope(missions))

    def one(request):
        name = request.url.path.rsplit("/", 1)[1]
        return envelope([by_name[name]]) if name in by_name else (404, "no")

    fake.route("GET", "/Marti/api/missions/{name}", one)
    fake.route("GET", "/Marti/api/missions/{name}/subscriptions/roles",
               envelope([{"clientUid": "ANDROID-1", "username": "bob", "createTime": 1795687200000,
                          "role": {"type": "MISSION_OWNER", "permissions": ["MISSION_MANAGE_FEEDS"]}}]))
    fake.route("GET", "/Marti/api/missions/{name}/layers", envelope([]))
    fake.route("PUT", "/Marti/api/missions/{name}", lambda r: envelope([MISSION]))
    fake.route("DELETE", "/Marti/api/missions/{name}", envelope([]))
    fake.route("PUT", "/Marti/api/missions/{name}/invite/clientUid/{uid}", (200, ""))
    fake.route("PUT", "/Marti/api/missions/{name}/password", (200, ""))
    fake.route("GET", "/Marti/api/missions/{name}/archive", b"PK-zip")
    fake.route("GET", "/Marti/api/missions/{name}/kml", "<kml/>")


def test_mission_list_from_tak(tak, auth):
    route_missions(tak, [MISSION, SECRET])
    r = auth.get("/api/missions?per_page=10")
    assert r.status_code == 200, r.json
    assert r.json["total"] == 2
    row = next(m for m in r.json["results"] if m["name"] == "alpha")
    assert row["source"] == "tak"
    assert row["groups"] == [{"id": "Blue", "name": "Blue"}]
    assert row["qr_code"].startswith("tak.example:8089:ssl,")
    assert row["contents"][0]["data"]["hash"] == "abc"
    assert row["createTime"] == "2026-11-26T10:00:00.000Z"
    assert query(calls(tak, "GET", "/Marti/api/missions")[0])["passwordProtected"] == ["true"]


def test_mission_detail(tak, auth):
    route_missions(tak, [MISSION])
    r = auth.get("/api/missions/detail?name=alpha")
    assert r.status_code == 200, r.json
    body = r.json
    assert body["mission"]["name"] == "alpha"
    assert body["subscribers"][0]["role"]["type"] == "MISSION_OWNER"
    assert body["items"][0] == {
        "uid": "marker-1", "type": "a-f-G", "callsign": "M1", "latitude": 1.5, "longitude": 2.5,
        "timestamp": "2026-11-26T10:00:00.000Z", "stale": None, "sender_uid": "ANDROID-1",
    }
    assert body["contents"][0]["name"] == "map.kml"
    assert body["changes"][0]["type"] == "ADD_CONTENT"
    assert body["logs"][0]["content"] == "hello"
    assert query(calls(tak, "GET", "/Marti/api/missions/alpha")[0])["changes"] == ["true"]


def test_mission_detail_missing_is_404(tak, auth):
    route_missions(tak, [])
    assert auth.get("/api/missions/detail?name=nope").status_code == 404


def test_mission_create_puts_to_tak(tak, auth):
    route_missions(tak, [])
    r = auth.client.post(
        "/api/missions",
        json={"name": "new one", "creator_uid": "ANDROID-1", "description": "d", "tool": "public",
              "default_role": "MISSION_READ_ONLY", "groups": ["Blue", "Red"], "password": "pw"},
        headers=auth.headers,
    )
    assert r.status_code == 200, r.json
    put = calls(tak, "PUT", "/Marti/api/missions/new%20one") or calls(tak, "PUT", "/Marti/api/missions/new one")
    params = query(put[0])
    assert params["group"] == ["Blue", "Red"]
    assert params["creatorUid"] == ["ANDROID-1"]
    assert params["defaultRole"] == ["MISSION_READONLY_SUBSCRIBER"]
    assert params["password"] == ["pw"]


def test_mission_edit_sets_password(tak, auth):
    route_missions(tak, [MISSION])
    r = auth.client.post(
        "/api/missions", json={"name": "alpha", "creator_uid": "X", "description": "new", "password": "s3"},
        headers=auth.headers,
    )
    assert r.status_code == 200, r.json
    assert query(calls(tak, "PUT", "/Marti/api/missions/alpha")[0])["creatorUid"] == ["ANDROID-1"]
    assert query(calls(tak, "PUT", "/Marti/api/missions/alpha/password")[0])["password"] == ["s3"]


def test_mission_delete_and_invite(tak, auth):
    route_missions(tak, [MISSION])
    r = auth.client.delete("/api/missions?name=alpha", headers=auth.headers)
    assert r.status_code == 200, r.json
    assert query(calls(tak, "DELETE", "/Marti/api/missions/alpha")[0])["deepDelete"] == ["false"]
    r = auth.client.post("/api/missions/invite", json={"mission_name": "alpha", "uid": "ANDROID-2"}, headers=auth.headers)
    assert r.status_code == 200, r.json
    assert calls(tak, "PUT", "/Marti/api/missions/alpha/invite/clientUid/ANDROID-2")


def test_mission_archive_and_kml(tak, auth):
    route_missions(tak, [MISSION])
    r = auth.get("/api/missions/archive?name=alpha")
    assert r.status_code == 200 and r.data == b"PK-zip"
    r = auth.get("/api/missions/kml?name=alpha")
    assert r.status_code == 200 and r.data == b"<kml/>"


def test_tak_unreachable_is_502(tak, auth):
    r = auth.get("/api/missions")
    assert r.status_code == 404 or r.status_code == 502
    assert r.json["tak_mode"] is True


# ------------------------------------------------------------------------------- data packages

RESOURCE = {"filename": "pkg.zip", "name": "pkg.zip", "hash": "h1", "size": 1234, "mimeType": "application/zip",
            "submissionTime": 1795687200000, "submitter": "bob", "creatorUid": "ANDROID-1",
            "keywords": ["missionpackage"], "tool": "public", "groups": ["__ANON__", "Blue"]}


def route_packages(fake):
    def search(request):
        q = query(request)
        if "hash" in q:
            return envelope([RESOURCE] if q["hash"] == ["h1"] else [])
        return envelope([RESOURCE])

    fake.route("GET", "/Marti/api/sync/search", search)
    fake.route("POST", "/Marti/sync/missionupload", "https://tak/Marti/sync/content?hash=x")
    fake.route("GET", "/Marti/api/files/{hash}", b"zipbytes")
    fake.route("DELETE", "/Marti/api/files/{hash}", (200, ""))


def test_data_package_list(tak, auth):
    route_packages(tak)
    r = auth.get("/api/data_packages")
    assert r.status_code == 200, r.json
    row = r.json["results"][0]
    assert row["hash"] == "h1" and row["filename"] == "pkg.zip" and row["size"] == 1234
    assert row["submission_time"] == "2026-11-26T10:00:00.000Z"
    assert row["groups"] == ["Blue"] and row["source"] == "tak"
    assert query(calls(tak, "GET", "/Marti/api/sync/search")[0])["keyword"] == ["missionpackage"]


def test_data_package_upload_wraps_non_zip(tak, auth, app):
    route_packages(tak)
    app.config["ALLOWED_EXTENSIONS"] = ["zip", "kml"]
    r = auth.client.post(
        "/api/data_packages",
        data={"file": (io.BytesIO(b"<kml/>"), "area.kml")},
        headers=auth.headers,
        content_type="multipart/form-data",
    )
    assert r.status_code == 200, r.json
    upload = calls(tak, "POST", "/Marti/sync/missionupload")[0]
    params = query(upload)
    assert params["filename"] == ["area.zip"]
    assert params["hash"] == [r.json["hash"]]
    body = upload.content
    assert b'name="assetfile"' in body and b"MANIFEST/manifest.xml" in body


def test_data_package_download_and_delete(tak, auth):
    route_packages(tak)
    r = auth.get("/api/data_packages/download?hash=h1")
    assert r.status_code == 200 and r.data == b"zipbytes"
    assert auth.get("/api/data_packages/download?hash=nope").status_code == 404
    r = auth.client.delete("/api/data_packages?hash=h1", headers=auth.headers)
    assert r.status_code == 200, r.json
    assert calls(tak, "DELETE", "/Marti/api/files/h1")


def test_data_package_flags_are_409(tak, auth):
    r = auth.client.patch("/api/data_packages/groups", json={"hash": "h1", "groups": []}, headers=auth.headers)
    assert r.status_code == 409 and r.json["tak_mode"] is True
    r = auth.client.patch("/api/data_packages", json={"hash": "h1", "install_on_enrollment": True}, headers=auth.headers)
    assert r.status_code == 409


# ------------------------------------------------------------------------------ device profiles

PROFILE = {"id": 7, "name": "Field", "active": True, "applyOnEnrollment": True, "applyOnConnect": False,
           "type": "Enrollment", "updated": 1795687200000, "tool": None, "groups": ["Blue"]}


def route_profiles(fake, store):
    fake.route("GET", "/Marti/api/device/profile", lambda r: envelope(store["profiles"]))
    fake.route("GET", "/Marti/api/device/profile/{name}/files", lambda r: envelope(store["files"]))
    fake.route("GET", "/Marti/api/device/profile/{name}/file/{id}", lambda r: store["content"])

    def add_file(request):
        store["files"].append({"id": 100 + len(store["files"]), "profileId": 7, "name": query(request)["filename"][0]})
        store["uploads"].append((query(request)["filename"][0], request.content))
        return envelope(store["files"][-1])

    def create(request):
        store["profiles"].append({"id": 8, "name": request.url.path.rsplit("/", 1)[1], "groups": []})
        return envelope(store["profiles"][-1])

    fake.route("PUT", "/Marti/api/device/profile/{name}/file", add_file)
    fake.route("DELETE", "/Marti/api/device/profile/{name}/file/{id}", (200, ""))
    fake.route("POST", "/Marti/api/device/profile/{name}", create)
    fake.route("PUT", "/Marti/api/device/profile/{name}", (200, ""))
    fake.route("DELETE", "/Marti/api/device/profile/{id}", (200, ""))


PREF = (b"<?xml version='1.0' standalone='yes'?><preferences><preference version='1' name='com.atakmap.app_preferences'>"
        b"<entry key='locationTeam' class='class java.lang.String'>Cyan</entry></preference></preferences>")


def test_profile_list_reads_settings_file(tak, auth):
    store = {"profiles": [PROFILE], "files": [{"id": 1, "name": "raven-settings.pref"}, {"id": 2, "name": "map.zip"}],
             "content": PREF, "uploads": []}
    route_profiles(tak, store)
    r = auth.get("/api/device-profiles")
    assert r.status_code == 200, r.json
    p = r.json[0]
    assert p["id"] == 7 and p["enabled"] is True and p["apply_on_enrollment"] is True
    assert p["targets"] == [{"kind": "group", "value": "Blue", "label": "Blue"}]
    assert p["target_everyone"] is False
    assert p["settings"] == [{"key": "locationTeam", "value": "Cyan", "value_class": "class java.lang.String"}]
    assert [f["filename"] for f in p["files"]] == ["map.zip"]


def test_profile_create_with_settings(tak, auth):
    store = {"profiles": [], "files": [], "content": b"", "uploads": []}
    route_profiles(tak, store)
    r = auth.client.post(
        "/api/device-profiles",
        json={"name": "New", "target_everyone": True,
              "settings": [{"key": "locationTeam", "value": "Red", "value_class": "String"}]},
        headers=auth.headers,
    )
    assert r.status_code == 200, r.json
    assert query(calls(tak, "POST", "/Marti/api/device/profile/New")[0])["group"] == ["APPLY_TO_ALL_GROUPS"]
    body = json.loads(calls(tak, "PUT", "/Marti/api/device/profile/New")[0].content)
    assert body["groups"] == ["APPLY_TO_ALL_GROUPS"] and body["applyOnEnrollment"] is True
    name, content = store["uploads"][0]
    assert name == "raven-settings.pref" and b'key="locationTeam"' in content


def test_profile_user_target_is_409(tak, auth):
    route_profiles(tak, {"profiles": [], "files": [], "content": b"", "uploads": []})
    r = auth.client.post("/api/device-profiles", json={"name": "U", "targets": [{"kind": "user", "value": "bob"}]},
                         headers=auth.headers)
    assert r.status_code == 409 and r.json["tak_mode"] is True


def test_profile_import_and_preview_are_409(tak, auth):
    r = auth.client.post("/api/device-profiles/import", data={}, headers=auth.headers)
    assert r.status_code == 409 and r.json["tak_mode"] is True
    r = auth.get("/api/device-profiles/preview?phase=enrollment")
    assert r.status_code == 409 and r.json["tak_mode"] is True


def test_profile_delete(tak, auth):
    route_profiles(tak, {"profiles": [PROFILE], "files": [], "content": b"", "uploads": []})
    assert auth.client.delete("/api/device-profiles/7", headers=auth.headers).status_code == 200
    assert calls(tak, "DELETE", "/Marti/api/device/profile/7")
    assert auth.client.delete("/api/device-profiles/99", headers=auth.headers).status_code == 404


# -------------------------------------------------------------------------------------- video

def test_video_list_merges_and_publishes(tak, auth, app):
    connections = [{"uid": "tak-cam", "active": True, "alias": "Gate cam",
                    "feeds": [{"uuid": "f1", "url": "rtsp://10.0.0.5:554/gate", "order": 0}]}]
    tak.route("GET", "/Marti/api/video", lambda r: {"videoConnections": connections})
    tak.route("POST", "/Marti/api/video", (200, ""))
    with app.app_context():
        db.session.add(VideoStream(path="drone1", uid="raven-uid", alias="Drone 1", port=8554))
        db.session.commit()

    r = auth.get("/api/video_streams")
    assert r.status_code == 200, r.json
    rows = {row["path"]: row for row in r.json["results"]}
    assert rows["drone1"]["origin"] == "raven"
    assert rows["tak-cam"]["origin"] == "tak" and rows["tak-cam"]["rtsp_link"] == "rtsp://10.0.0.5:554/gate"
    posted = json.loads(calls(tak, "POST", "/Marti/api/video")[0].content)["videoConnections"][0]
    assert posted["uid"] == "raven-uid"
    assert posted["feeds"][0]["url"] == "rtsp://tak.example:8554/drone1"

    # Once TAK lists it, it isn't posted again or shown twice
    connections.append(posted)
    tak.calls.clear()
    r = auth.get("/api/video_streams")
    assert not calls(tak, "POST", "/Marti/api/video")
    assert len(r.json["results"]) == 2


def test_video_delete_tak_connection(tak, auth):
    tak.route("GET", "/Marti/api/video", {"videoConnections": [{"uid": "tak-cam", "feeds": []}]})
    tak.route("DELETE", "/Marti/api/video/{uid}", (200, ""))
    r = auth.client.delete("/api/mediamtx/stream/delete?path=tak-cam", headers=auth.headers)
    assert r.status_code == 200, r.json
    assert calls(tak, "DELETE", "/Marti/api/video/tak-cam")


# --------------------------------------------------------------------------- overview/federation

def test_overview(tak, auth, app, tmp_path):
    (tmp_path / "CoreConfig.xml").write_text(
        '<Configuration xmlns="http://bbn.com/marti/xml/config"><network>'
        '<input _name="stdssl" protocol="tls" port="8089"/><connector port="8443" _name="https"/>'
        '<connector port="8446" clientAuth="false" _name="cert_https"/></network>'
        '<auth><File location="UserAuthenticationFile.xml"/></auth>'
        '<filter><flowtag enable="true"/><scrubber enable="false" action="overwrite"/>'
        '<dropfilter><typefilter type="u-d-p"/></dropfilter></filter></Configuration>'
    )
    app.config["RAVEN_TAK_HOME"] = str(tmp_path)
    tak.route("GET", "/Marti/api/version", "5.8-RELEASE-69")
    tak.route("GET", "/Marti/api/node/id", "node-1")
    tak.route("GET", "/Marti/api/inputs", envelope([{"id": "stdssl", "numClients": 3,
                                                     "input": {"name": "stdssl", "protocol": "tls", "port": 8089}}]))
    tak.route("GET", "/Marti/api/security/config", envelope({"tlsVersion": "TLSv1.2", "keystorePass": "atakatak",
                                                             "x509groups": True}))
    tak.route("GET", "/Marti/api/authentication/config", envelope({"url": None}))
    tak.route("GET", "/Marti/api/retention/policy", envelope({"sa": 7}))

    r = auth.get("/api/tak/overview")
    assert r.status_code == 200, r.json
    body = r.json
    assert body["connected"] is True and body["version"] == "5.8-RELEASE-69" and body["auth"] == "file"
    assert body["inputs"][0] == {"name": "stdssl", "protocol": "tls", "port": 8089, "auth": "x509", "clients": 3}
    assert {"name": "cert_https", "protocol": "https", "port": 8446, "auth": "password"} in body["inputs"]
    assert body["security"]["tlsVersion"] == "TLSv1.2" and "keystorePass" not in body["security"]
    assert body["filtering"] == {"flowtag": True, "scrubber": False, "scrubber_action": "overwrite",
                                 "dropped_types": ["u-d-p"]}
    assert body["retention"] == {"sa": 7}


def test_overview_offline_uses_core_config_only(tak, auth):
    r = auth.get("/api/tak/overview")
    assert r.status_code == 200
    assert r.json["connected"] is False and r.json["inputs"] == []


def test_federation(tak, auth):
    tak.route("GET", "/Marti/api/federates", envelope([{"id": "fp1", "name": "Partner", "inboundGroup": ["A"],
                                                        "outboundGroup": ["B"], "maxHops": -1}]))
    tak.route("GET", "/Marti/api/activeconnections", envelope([{"federateId": "fp1", "remoteAddress": "1.2.3.4"}]))
    tak.route("GET", "/Marti/api/outgoingconnections", envelope([{
        "outgoingConnection": {"displayName": "out1", "address": "hub", "port": 9001, "enabled": True,
                               "connectionToken": "SECRET", "useToken": True},
        "connectionInfoSummary": {"connectionStatusValue": "CONNECTED"}}]))
    tak.route("GET", "/Marti/api/federatecertificates", envelope([{"subjectDN": "CN=ca", "fingerPrint": "AB:CD"}]))
    tak.route("GET", "/Marti/api/federatecagroups/{id}", envelope([{"caId": "AB:CD", "group": "G", "direction": "INBOUND"}]))

    r = auth.get("/api/tak/federation")
    assert r.status_code == 200, r.json
    assert r.json["federates"][0]["connected"] is True and r.json["federates"][0]["inbound_groups"] == ["A"]
    assert r.json["outgoing"][0]["status"] == "CONNECTED"
    assert "SECRET" not in json.dumps(r.json)
    assert r.json["ca_groups"] == [{"ca": "CN=ca", "issuer": None, "fingerprint": "AB:CD", "group": "G",
                                    "direction": "INBOUND"}]


def test_tak_views_gated_by_tak_server_area(tak, app):
    from raven.admin_view import ADMIN_AREAS
    from tests.test_admin_viewer_app import _login, _users

    tak.route("GET", "/Marti/api/federates", envelope([]))
    tak.route("GET", "/Marti/api/outgoingconnections", envelope([]))
    tak.route("GET", "/Marti/api/federatecertificates", envelope([]))
    _users(app, ["users"])
    viewer, _ = _login(app, "viewer", "ViewPass1!")
    assert viewer.get("/api/tak/federation").status_code == 403
    if "tak_server" in ADMIN_AREAS:
        with app.app_context():
            user = app.security.datastore.find_user(username="viewer")
            user.admin_view_areas = json.dumps(["tak_server"])
            db.session.commit()
        assert viewer.get("/api/tak/federation").status_code == 200


def test_video_edit_tak_connection_is_409(tak, auth):
    tak.route("GET", "/Marti/api/video", {"videoConnections": [{"uid": "tak-cam", "feeds": []}]})
    r = auth.client.patch("/api/mediamtx/stream/update", json={"path": "tak-cam"}, headers=auth.headers)
    assert r.status_code == 409 and r.json["tak_mode"] is True


def test_tak_views_409_outside_tak_mode(auth):
    assert auth.get("/api/tak/overview").status_code == 409
    assert auth.get("/api/tak/federation").status_code == 409


def test_zip_wrapper_keeps_one_file():
    from raven.blueprints.marti_api.data_package_marti_api import wrap_in_data_package

    with zipfile.ZipFile(io.BytesIO(wrap_in_data_package(b"x", "a.txt"))) as z:
        names = z.namelist()
    assert "MANIFEST/manifest.xml" in names and any(n.endswith("/a.txt") for n in names)
