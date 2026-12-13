"""
Tests for Federation Hub "Users routing": raven/fedhub_routing.py (the policy helper, the
route groups) and /api/fedhub/user_routes in federation_hub_api.py, plus the partner routes
that have to keep routing intact (PATCH, DELETE, overview) and the group APIs that hide the
route groups.

The hub is test_fedhub_partners' FakeHub.
"""

import copy
import time

import pytest
from flask_security import hash_password

from raven import fedhub_partners as fp
from raven import fedhub_routing as routing
from raven.fedhub_bridge_control import notify_routes_changed as _REAL_NOTIFY
from raven.extensions import db
from raven.models.AuditEvent import AuditEvent
from tests.test_fedhub_partners import (  # noqa: F401 (app, hub, admin are fixtures)
    FakeResponse,
    OTHER,
    OWN,
    admin,
    api,
    app,
    hub,
    live_policy,
    minimal_policy,
    post_partner,
    tak_uid,
)

PARTNER = OTHER["uid"]  # the live policy's "VPN" partner (CA node vpn-node only)
TOKEN = routing.route_token(PARTNER)
ROUTED = {"type": "allowed", "allowed": [TOKEN], "disallowed": []}
# A partner's share once its last routed user went: the routed share, plus the block on what
# routed users send (fedhub_routing.ROUTED_MARKER), so it lets nothing through
LEFT_OVER = routing.with_marker(ROUTED)


# --- helpers ------------------------------------------------------------------------------


@pytest.fixture
def full_app(app):
    """The partners test app plus the group/user APIs and a few accounts."""
    from raven.blueprints.raven_api.group_api import group_api
    from raven.blueprints.raven_api.user_api import user_api_blueprint

    app.register_blueprint(group_api)
    app.register_blueprint(user_api_blueprint)
    with app.app_context():
        from raven.models.EUD import EUD
        from raven.models.Group import Group, GroupTypeEnum

        ds = app.security.datastore
        ds.find_or_create_role("admin_viewer")
        ds.create_user(username="alice", password=hash_password("x"))
        ds.create_user(username="bob", password=hash_password("x"), active=False)
        ds.create_user(username="plain", password=hash_password("x"))
        ds.create_user(username="viewer", password=hash_password("x"), roles=["admin_viewer"])
        ds.create_user(username=app.config["RAVEN_FEDHUB_FEDERATE_USERNAME"], password=hash_password("x"))
        remote = ds.create_user(username="remote-guy", password=hash_password("x"))
        db.session.flush()
        eud = EUD()
        eud.uid = "fed-eud-1"
        eud.user_id = remote.id
        eud.federated_from = "partner-server-id"
        db.session.add(eud)
        anon = Group()
        anon.name = "__ANON__"
        anon.type = GroupTypeEnum.SYSTEM
        anon.bitpos = 2
        db.session.add(anon)
        db.session.commit()
    return app


def login(app, username):
    client = app.test_client()
    with app.app_context():
        uniquifier = app.security.datastore.find_user(username=username).fs_uniquifier
    with client.session_transaction() as session:
        session["_user_id"] = uniquifier
        session["_fresh"] = True
        session["fs_cc"] = "set"
        session["fs_paa"] = time.time()
    return client


def uid_of(app, username):
    with app.app_context():
        return app.security.datastore.find_user(username=username).id


def share_filters(policy, partner_id):
    """{node id: share filter} for each of the partner's nodes."""
    own = fp.own_node(policy, OWN["uid"])
    entry = fp.find_entry(policy, OWN["uid"], partner_id)
    out = {}
    for node in fp._entry_nodes(entry):
        rule = fp._rule(policy, own["id"], node["id"])
        out[node["id"]] = fp.filter_from_rule(rule) if rule else None
    return out


def route_group(app, partner_id):
    """(group, [(username, direction, enabled)]) or (None, [])."""
    with app.app_context():
        from raven.models.Group import Group
        from raven.models.GroupUser import GroupUser
        from raven.models.user import User

        group = Group.query.filter_by(name=routing.route_token(partner_id)).first()
        if group is None:
            return None, []
        rows = (
            db.session.query(User.username, GroupUser.direction, GroupUser.enabled)
            .join(User, User.id == GroupUser.user_id)
            .filter(GroupUser.group_id == group.id)
            .order_by(User.username)
            .all()
        )
        return {"name": group.name, "type": group.type, "locked": group.locked}, [tuple(r) for r in rows]


def route_rows(app):
    with app.app_context():
        from raven.models.FederationUserRoute import FederationUserRoute

        return sorted((r.user_id, r.partner_id) for r in FederationUserRoute.query.all())


def put_routes(client, partner_id, user_ids):
    from urllib.parse import quote

    return client.put(f"/api/fedhub/user_routes/{quote(partner_id, safe='')}", json={"user_ids": user_ids})


def two_node_policy():
    """A policy with a partner we dial: CA node + outgoing node."""
    policy, pid = fp.add_partner(
        minimal_policy(), OWN, name="TAK X", kind="tak_server", direction="we_dial",
        ca_uid="CN=X-abc", host="tak.partner.example", port=9001,
    )
    return policy, pid


# --- the pure policy helper ---------------------------------------------------------------------


def test_route_token_is_stable_and_recognised():
    assert routing.route_token(PARTNER) == TOKEN
    assert routing.is_route_token(TOKEN) and not routing.is_route_token("Ops")
    assert routing.is_routed_share(ROUTED, PARTNER)
    assert not routing.is_routed_share(dict(ROUTED, allowed=[TOKEN, "x"]), PARTNER)
    assert not routing.is_routed_share(dict(ROUTED, disallowed=["x"]), PARTNER)
    assert not routing.is_routed_share(ROUTED, "someone-else")


def test_apply_routes_sets_token_filter_on_every_partner_node():
    policy, pid = two_node_policy()
    before = copy.deepcopy(policy)
    new, changed = routing.apply_routes_to_policy(policy, OWN["uid"], pid, True)
    assert changed and policy == before  # pure
    filters = share_filters(new, pid)
    assert len(filters) == 2
    assert all(f == routing.routed_share(pid) for f in filters.values())
    # receive rules untouched
    own = fp.own_node(new, OWN["uid"])
    for node_id in filters:
        assert fp.filter_from_rule(fp._rule(new, node_id, own["id"]))["type"] == "allGroups"
    again, changed = routing.apply_routes_to_policy(new, OWN["uid"], pid, True)
    assert not changed and again == new


def test_apply_routes_creates_missing_share_rule():
    policy = live_policy()
    policy["policy"]["rules"] = [r for r in policy["policy"]["rules"] if r["id"] != "r1"]
    new, changed = routing.apply_routes_to_policy(policy, OWN["uid"], PARTNER, True)
    assert changed and share_filters(new, PARTNER) == {"vpn-node": ROUTED}


def test_removing_last_route_never_opens_the_share_filter():
    policy, pid = two_node_policy()
    left_over = routing.with_marker(routing.routed_share(pid))
    routed, _ = routing.apply_routes_to_policy(policy, OWN["uid"], pid, True)
    unrouted, changed = routing.apply_routes_to_policy(routed, OWN["uid"], pid, False)
    assert changed and all(f == left_over for f in share_filters(unrouted, pid).values())

    # The admin's own filter is kept, with the marker blocked
    custom = copy.deepcopy(routed)
    own = fp.own_node(custom, OWN["uid"])
    entry = fp.find_entry(custom, OWN["uid"], pid)
    fp.set_rule(custom, own, entry["ca_node"], {"type": "allowed", "allowed": ["Ops"], "disallowed": []})
    kept, changed = routing.apply_routes_to_policy(custom, OWN["uid"], pid, False)
    filters = share_filters(kept, pid)
    assert filters[entry["ca_node"]["id"]] == {
        "type": "allowedAndDisallowed", "allowed": ["Ops"], "disallowed": [routing.ROUTED_MARKER]}
    assert filters[entry["outgoing"]["id"]] == left_over
    # A partner that never had routes keeps its filter, with the marker blocked
    untouched, changed = routing.apply_routes_to_policy(policy, OWN["uid"], pid, False)
    assert all(f == routing.with_marker(fp.ALL_GROUPS) for f in share_filters(untouched, pid).values())


def test_restore_after_id_change_recognises_previous_token():
    policy, pid = two_node_policy()
    routed, _ = routing.apply_routes_to_policy(policy, OWN["uid"], pid, True)
    # Pretend the partner used to be "old-id": its filter carries the old token
    own = fp.own_node(routed, OWN["uid"])
    for node in fp._entry_nodes(fp.find_entry(routed, OWN["uid"], pid)):
        fp.set_rule(routed, own, node, routing.routed_share("old-id"))
    moved, changed = routing.apply_routes_to_policy(routed, OWN["uid"], pid, True, previous_id="old-id")
    assert changed and all(f == routing.routed_share(pid) for f in share_filters(moved, pid).values())
    cleared, _ = routing.apply_routes_to_policy(routed, OWN["uid"], pid, False, previous_id="old-id")
    assert all(
        f == routing.with_marker(routing.routed_share("old-id")) for f in share_filters(cleared, pid).values()
    )


def test_apply_routes_errors():
    with pytest.raises(fp.PartnerError) as e:
        routing.apply_routes_to_policy(live_policy(), OWN["uid"], "nope", True)
    assert e.value.status == 404
    no_own = live_policy()
    no_own["policy"]["entities"] = [x for x in no_own["policy"]["entities"] if x["id"] != "own-node"]
    with pytest.raises(fp.PartnerError) as e:
        routing.apply_routes_to_policy(no_own, OWN["uid"], PARTNER, True)
    assert e.value.code == "own_ca_missing"
    same, changed = routing.apply_routes_to_policy(no_own, OWN["uid"], PARTNER, False)
    assert not changed


def test_routed_share_is_healthy_in_problems_and_checks():
    routed, _ = routing.apply_routes_to_policy(live_policy(), OWN["uid"], PARTNER, True)
    entry = fp.find_entry(routed, OWN["uid"], PARTNER)
    assert "filter_not_all_groups" not in fp.partner_problems(entry, routed, OWN["uid"], [OWN, OTHER], [])
    partner = fp.build_partner(entry, routed, OWN["uid"], [OWN, OTHER])
    checks = {c["code"]: c for c in fp.build_checks(
        entry, partner, routed, OWN["uid"], [OWN, OTHER], [],
        resolver=lambda h: (True, ["192.0.2.1"], None), connector=lambda h, p, timeout=3: (True, None),
    )}
    assert checks["filter_compatible"]["level"] == "ok"
    assert checks["filter_compatible"]["detail"] == "Only routed users are shared"
    # Another partner's token is still a plain group filter
    other, _ = routing.apply_routes_to_policy(live_policy(), OWN["uid"], PARTNER, True)
    own = fp.own_node(other, OWN["uid"])
    fp.set_rule(other, own, fp.find_entry(other, OWN["uid"], PARTNER)["ca_node"], routing.routed_share("x"))
    entry = fp.find_entry(other, OWN["uid"], PARTNER)
    assert "filter_not_all_groups" in fp.partner_problems(entry, other, OWN["uid"], [OWN, OTHER], [])


# --- GET / PUT ------------------------------------------------------------------------------


def test_get_lists_local_users_and_partners(full_app, admin, hub):
    r = admin.get("/api/fedhub/user_routes")
    assert r.status_code == 200, r.json
    names = [u["username"] for u in r.json["users"]]
    assert names == sorted(["admin", "alice", "bob", "plain", "viewer"])
    assert "Server" not in names and "remote-guy" not in names
    bob = next(u for u in r.json["users"] if u["username"] == "bob")
    assert bob["active"] is False and bob["partners"] == []
    ids = [p["id"] for p in r.json["partners"]]
    assert PARTNER in ids
    vpn = next(p for p in r.json["partners"] if p["id"] == PARTNER)
    assert set(vpn) == {"id", "name", "enabled", "status", "kind", "share", "receive"}
    assert vpn["name"] == "Pub Server"
    assert r.json["orphans"] == []
    # Same values as the partner cards (overview / partner routes)
    cards = {p["id"]: p for p in admin.get("/api/fedhub/overview").json["partners"]}
    for p in r.json["partners"]:
        assert p["status"] in ("connected", "waiting", "disabled", "error", None)
        card = cards[p["id"]]
        assert (p["status"], p["share"], p["receive"], p["kind"], p["enabled"]) == (
            card["status"], card["share"], card["receive"], card["kind"], card["enabled"])
    assert vpn["share"] == fp.ALL_GROUPS and vpn["receive"] == fp.ALL_GROUPS


def test_get_partner_status_and_filters_follow_the_hub(full_app, admin, hub):
    put_routes(admin, PARTNER, [uid_of(full_app, "alice")])
    admin.patch(f"/api/fedhub/partners/{PARTNER}", json={"enabled": False})
    vpn = next(p for p in admin.get("/api/fedhub/user_routes").json["partners"] if p["id"] == PARTNER)
    assert vpn["status"] == "disabled" and vpn["enabled"] is False
    assert vpn["share"] == ROUTED and vpn["receive"] == fp.ALL_GROUPS


def test_put_routes_users_and_applies_share_filter(full_app, admin, hub):
    alice, bob = uid_of(full_app, "alice"), uid_of(full_app, "bob")
    r = put_routes(admin, PARTNER, [bob, alice, alice])
    assert r.status_code == 200, r.json
    by_name = {u["username"]: u["partners"] for u in r.json["users"]}
    assert by_name["alice"] == [PARTNER] and by_name["bob"] == [PARTNER] and by_name["plain"] == []
    assert share_filters(hub.active, PARTNER) == {"vpn-node": ROUTED}
    assert route_rows(full_app) == sorted([(alice, PARTNER), (bob, PARTNER)])

    group, members = route_group(full_app, PARTNER)
    assert group == {"name": TOKEN, "type": "SYSTEM", "locked": True}
    assert members == [("alice", "OUT", True), ("bob", "OUT", True)]  # receive only

    with full_app.app_context():
        last = AuditEvent.query.order_by(AuditEvent.id.desc()).first()
        assert last.action == "update_user_routes" and last.success
        assert last.summary.startswith("Changed federation user routing")

    # Partners carry the count of routed users
    overview = admin.get("/api/fedhub/overview").json
    assert next(p for p in overview["partners"] if p["id"] == PARTNER)["routed_users"] == 2

    # Shrinking keeps the filter, syncs the group
    r = put_routes(admin, PARTNER, [alice])
    assert r.status_code == 200
    assert route_group(full_app, PARTNER)[1] == [("alice", "OUT", True)]
    calls = len(hub.paths("POST /saveFederationPolicy"))

    # Same set again: nothing to change on the hub
    assert put_routes(admin, PARTNER, [alice]).status_code == 200
    assert len(hub.paths("POST /saveFederationPolicy")) == calls


def test_put_empty_shares_nothing_and_drops_group(full_app, admin, hub):
    alice = uid_of(full_app, "alice")
    put_routes(admin, PARTNER, [alice])
    r = put_routes(admin, PARTNER, [])
    assert r.status_code == 200
    assert share_filters(hub.active, PARTNER) == {"vpn-node": LEFT_OVER}
    assert route_rows(full_app) == []
    assert route_group(full_app, PARTNER) == (None, [])


def test_put_empty_keeps_admins_own_filter(full_app, admin, hub):
    policy = copy.deepcopy(hub.active)
    policy["policy"]["rules"][0]["filter"] = {
        "groupsFilterType": "allowed", "allowedGroups": ["Ops"], "disallowedGroups": []}
    hub.active, hub.policies["Tak"] = copy.deepcopy(policy), copy.deepcopy(policy)
    assert put_routes(admin, PARTNER, []).status_code == 200
    assert share_filters(hub.active, PARTNER)["vpn-node"]["allowed"] == ["Ops"]


def test_put_validation(full_app, admin, hub):
    assert admin.put(f"/api/fedhub/user_routes/{PARTNER}", json={"users": []}).status_code == 400
    assert admin.put(f"/api/fedhub/user_routes/{PARTNER}", json={"user_ids": "1"}).status_code == 400
    assert admin.put(f"/api/fedhub/user_routes/{PARTNER}", json={"user_ids": [True]}).status_code == 400
    assert admin.put(f"/api/fedhub/user_routes/{PARTNER}", data="x").status_code == 400
    server = uid_of(full_app, full_app.config["RAVEN_FEDHUB_FEDERATE_USERNAME"])
    remote = uid_of(full_app, "remote-guy")
    for bad in (server, remote, 99999):
        r = put_routes(admin, PARTNER, [bad])
        assert r.status_code == 400 and r.json["code"] == "unknown_user" and r.json["user_ids"] == [bad]
    r = put_routes(admin, "nope", [uid_of(full_app, "alice")])
    assert r.status_code == 404
    assert route_rows(full_app) == []


def test_put_rolls_back_database_when_hub_fails(full_app, admin, hub):
    hub.fail_once["GET /activateFederationPolicy"] = 500
    r = put_routes(admin, PARTNER, [uid_of(full_app, "alice")])
    assert r.status_code == 502 and r.json["success"] is False
    assert route_rows(full_app) == []
    assert route_group(full_app, PARTNER) == (None, [])
    assert share_filters(hub.active, PARTNER) == {"vpn-node": fp.ALL_GROUPS}


def test_put_hub_down(full_app, admin, hub):
    hub.down = True
    r = put_routes(admin, PARTNER, [uid_of(full_app, "alice")])
    assert r.status_code == 503
    assert route_rows(full_app) == []


def test_get_with_hub_down_still_lists_users(full_app, admin, hub):
    hub.down = True
    r = admin.get("/api/fedhub/user_routes")
    assert r.status_code == 200
    assert r.json["partners"] == [] and r.json["orphans"] == [] and r.json["error"]
    assert any(u["username"] == "alice" for u in r.json["users"])


def test_auth(full_app, admin, hub):
    plain = login(full_app, "plain")
    assert plain.get("/api/fedhub/user_routes").status_code == 403
    assert put_routes(plain, PARTNER, []).status_code == 403
    viewer = login(full_app, "viewer")
    assert viewer.get("/api/fedhub/user_routes").status_code == 200
    assert put_routes(viewer, PARTNER, [uid_of(full_app, "alice")]).status_code == 403
    assert full_app.test_client().get("/api/fedhub/user_routes").status_code == 401
    assert route_rows(full_app) == []


def test_orphans_reported_and_cleared(full_app, admin, hub):
    alice = uid_of(full_app, "alice")
    with full_app.app_context():
        routing.set_partner_routes("gone-partner", [alice])
        db.session.commit()
    r = admin.get("/api/fedhub/user_routes")
    assert r.json["orphans"] == ["gone-partner"]
    assert next(u for u in r.json["users"] if u["username"] == "alice")["partners"] == ["gone-partner"]
    # Can't add users to it, but can forget it
    assert put_routes(admin, "gone-partner", [alice]).status_code == 404
    r = put_routes(admin, "gone-partner", [])
    assert r.status_code == 200 and r.json["orphans"] == []
    assert route_rows(full_app) == [] and route_group(full_app, "gone-partner") == (None, [])


# --- partner routes keep routing intact -----------------------------------------------------


def test_removing_partner_deletes_its_routes_and_group(full_app, admin, hub):
    alice = uid_of(full_app, "alice")
    put_routes(admin, PARTNER, [alice])
    r = admin.delete(f"/api/fedhub/partners/{PARTNER}?keep_ca=1")
    assert r.status_code == 200, r.json
    assert route_rows(full_app) == []
    assert route_group(full_app, PARTNER) == (None, [])


def test_failed_partner_removal_keeps_routes(full_app, admin, hub):
    alice = uid_of(full_app, "alice")
    put_routes(admin, PARTNER, [alice])
    hub.fail_once["GET /activateFederationPolicy"] = 500
    assert admin.delete(f"/api/fedhub/partners/{PARTNER}?keep_ca=1").status_code == 502
    assert route_rows(full_app) == [(alice, PARTNER)]


def test_patch_share_keeps_routing(full_app, admin, hub):
    put_routes(admin, PARTNER, [uid_of(full_app, "alice")])
    r = admin.patch(f"/api/fedhub/partners/{PARTNER}", json={"share": {"type": "allGroups"}})
    assert r.status_code == 200, r.json
    assert r.json["share"] == ROUTED and r.json["routed_users"] == 1
    assert "filter_not_all_groups" not in r.json["problems"]
    assert share_filters(hub.active, PARTNER) == {"vpn-node": ROUTED}
    # Other changes too
    r = admin.patch(f"/api/fedhub/partners/{PARTNER}", json={"name": "VPN 2"})
    assert r.status_code == 200 and r.json["share"] == ROUTED


def test_patch_without_routes_leaves_share_alone(full_app, admin, hub):
    r = admin.patch(f"/api/fedhub/partners/{PARTNER}",
                    json={"share": {"type": "allowed", "allowed": ["Ops"]}})
    assert r.status_code == 200 and r.json["share"]["allowed"] == ["Ops"]
    assert r.json["routed_users"] == 0


def test_check_route_reports_routing_as_ok(full_app, admin, hub):
    put_routes(admin, PARTNER, [uid_of(full_app, "alice")])
    r = admin.get(f"/api/fedhub/partners/{PARTNER}/check")
    by = {c["code"]: c for c in r.json}
    assert by["filter_compatible"]["level"] == "ok"


def test_partner_id_change_migrates_routes_and_group(full_app, admin, hub, monkeypatch):
    """update_partner can hand back a new id; routes, the share token and the route group
    follow it in the same operation."""
    old_id = "VPN Server_7399fa0c-cbaa-40b6-9c3c-3184959715e5"  # the outgoing-only partner
    new_id = "VPN Server_renamed"
    alice, bob = uid_of(full_app, "alice"), uid_of(full_app, "bob")
    assert put_routes(admin, old_id, [alice, bob]).status_code == 200
    assert share_filters(hub.active, old_id) == {"vpn-out": routing.routed_share(old_id)}
    with full_app.app_context():
        from raven.models.Group import Group

        bitpos = Group.query.filter_by(name=routing.route_token(old_id)).one().bitpos

    real = fp.update_partner

    def renaming(policy, own, partner_id, changes):
        policy, pid = real(policy, own, partner_id, changes)
        for entity in fp.entities(policy):
            if entity.get("name") == old_id:
                entity["name"] = new_id
        return policy, new_id

    monkeypatch.setattr(fp, "update_partner", renaming)
    r = admin.patch(f"/api/fedhub/partners/{old_id}", json={"enabled": True})
    assert r.status_code == 200, r.json
    assert r.json["id"] == new_id and r.json["routed_users"] == 2
    assert share_filters(hub.active, new_id) == {"vpn-out": routing.routed_share(new_id)}
    assert route_rows(full_app) == sorted([(alice, new_id), (bob, new_id)])
    assert route_group(full_app, old_id) == (None, [])
    group, members = route_group(full_app, new_id)
    assert group["name"] == routing.route_token(new_id)
    assert members == [("alice", "OUT", True), ("bob", "OUT", True)]
    with full_app.app_context():
        assert Group.query.filter_by(name=routing.route_token(new_id)).one().bitpos == bitpos


def test_partner_id_change_rolls_back_on_hub_failure(full_app, admin, hub, monkeypatch):
    old_id = "VPN Server_7399fa0c-cbaa-40b6-9c3c-3184959715e5"
    alice = uid_of(full_app, "alice")
    put_routes(admin, old_id, [alice])
    real = fp.update_partner

    def renaming(policy, own, partner_id, changes):
        policy, pid = real(policy, own, partner_id, changes)
        for entity in fp.entities(policy):
            if entity.get("name") == old_id:
                entity["name"] = "VPN Server_renamed"
        return policy, "VPN Server_renamed"

    monkeypatch.setattr(fp, "update_partner", renaming)
    hub.fail_once["GET /activateFederationPolicy"] = 500
    assert admin.patch(f"/api/fedhub/partners/{old_id}", json={"enabled": True}).status_code == 502
    assert route_rows(full_app) == [(alice, old_id)]
    assert route_group(full_app, old_id)[1] == [("alice", "OUT", True)]


def test_creating_partner_clears_leftover_routes(full_app, admin, hub):
    alice = uid_of(full_app, "alice")
    with full_app.app_context():
        routing.set_partner_routes(tak_uid(), [alice])
        db.session.commit()
    r = post_partner(admin)
    assert r.status_code == 201, r.json
    assert r.json["routed_users"] == 0
    assert route_rows(full_app) == []
    assert route_group(full_app, tak_uid()) == (None, [])


def test_new_label_matches_view():
    from raven.audit import ADMIN_ACTION_LABELS

    assert callable(api.update_user_routes)
    assert ADMIN_ACTION_LABELS["update_user_routes"] == "Changed federation user routing"


# --- route groups stay hidden ---------------------------------------------------------------


def test_route_groups_hidden_from_group_apis(full_app, admin, hub):
    alice = uid_of(full_app, "alice")
    put_routes(admin, PARTNER, [alice])

    names = [g["name"] for g in admin.get("/api/groups/all").json]
    assert "__ANON__" in names and TOKEN not in names
    listed = admin.get("/api/groups").json
    assert TOKEN not in [g["name"] for g in listed["results"]]
    alice_client = login(full_app, "alice")
    assert TOKEN not in [g["name"] for g in alice_client.get("/api/groups/all").json]

    # Refused for editing
    r = admin.delete("/api/groups/members", query_string={"username": "alice", "group_name": TOKEN, "direction": "OUT"})
    assert r.status_code == 400 and "Federation Hub" in r.json["error"]
    r = admin.delete("/api/groups", query_string={"group_name": TOKEN})
    assert r.status_code == 400 and "Federation Hub" in r.json["error"]
    r = admin.post("/api/groups", json={"name": "raven-route-abc"})
    assert r.status_code == 400
    assert route_group(full_app, PARTNER)[1] == [("alice", "OUT", True)]

    # A user's groups
    r = admin.get("/api/users/groups", query_string={"username": "alice"})
    assert TOKEN not in [g["group_name"] for g in r.json["results"]]
    r = admin.put("/api/users/groups", json={"username": "plain", "groups": [TOKEN], "direction": "OUT"})
    assert r.status_code == 404
    assert [m[0] for m in route_group(full_app, PARTNER)[1]] == ["alice"]


def test_known_groups_hide_route_tokens(full_app, admin, hub, monkeypatch):
    original = hub.route

    def groups(method, path, kwargs):
        if path.startswith("/getKnownGroupsForGraphNode/"):
            return FakeResponse(200, ["Ops", TOKEN, "Blue"])
        return original(method, path, kwargs)

    monkeypatch.setattr(hub, "route", groups)
    assert admin.get("/api/fedhub/known_groups/own-node").json == ["Ops", "Blue"]


# --- the migration ---------------------------------------------------------------------------


def test_migration_upgrade_and_downgrade(tmp_path):
    import importlib.util
    import os

    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    import raven

    versions = os.path.join(os.path.dirname(raven.__file__), "migrations", "versions")

    def load(name):
        spec = importlib.util.spec_from_file_location(name, os.path.join(versions, f"{name}.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    chain = [load(n) for n in ("9c4e1d2b7a31_baseline", "4e932cbe1fb6_packages_tak_prereq_to_string",
                               "b7d3e5a1c2f4_user_source", "c5f1a7d93e20_federation_user_routes")]
    for earlier, later in zip(chain, chain[1:]):
        assert later.down_revision == earlier.revision
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    try:
        with engine.begin() as conn:
            with Operations.context(MigrationContext.configure(conn)):
                for m in chain:
                    m.upgrade()
        inspector = sa.inspect(engine)
        cols = {c["name"]: c for c in inspector.get_columns("federation_user_routes")}
        assert set(cols) == {"id", "user_id", "partner_id", "created_at"}
        assert not cols["partner_id"]["nullable"]
        fks = inspector.get_foreign_keys("federation_user_routes")
        assert fks[0]["referred_table"] == "user" and fks[0]["options"].get("ondelete") == "CASCADE"
        assert {"ix_federation_user_routes_partner_id", "ix_federation_user_routes_user_id"} <= {
            i["name"] for i in inspector.get_indexes("federation_user_routes")}
        assert [u["column_names"] for u in inspector.get_unique_constraints("federation_user_routes")] == [
            ["user_id", "partner_id"]]
        with engine.begin() as conn:
            with Operations.context(MigrationContext.configure(conn)):
                chain[-1].downgrade()
        assert "federation_user_routes" not in sa.inspect(engine).get_table_names()
    finally:
        engine.dispose()


def test_route_groups_hidden_from_tak_clients(full_app, admin, hub, monkeypatch):
    from raven.blueprints.marti_api import group_marti_api

    full_app.register_blueprint(group_marti_api.group_api, name="marti_group_api")

    class Subject:
        commonName = "alice"

    class Cert:
        def get_subject(self):
            return Subject()

    monkeypatch.setattr(group_marti_api, "verify_client_cert", lambda: Cert())
    with full_app.app_context():
        from raven.models.Group import Group
        from raven.models.GroupUser import GroupUser

        anon = Group.query.filter_by(name="__ANON__").one()
        alice = uid_of(full_app, "alice")
        for direction in ("IN", "OUT"):
            db.session.add(GroupUser(user_id=alice, group_id=anon.id, direction=direction, enabled=True))
        db.session.commit()
    put_routes(admin, PARTNER, [uid_of(full_app, "alice")])
    r = full_app.test_client().get("/Marti/api/groups/all")
    assert r.status_code == 200
    names = [g["name"] for g in r.json["data"]]
    assert names.count("__ANON__") == 2 and TOKEN not in names


# --- deleting a routed user / live unbinding (integration fixes) -----------------------------


def _delete_user(client, username):
    return client.post("/api/user/delete", json={"username": username})


class _RabbitCalls(list):
    bound = None


@pytest.fixture
def no_rabbit(monkeypatch):
    """Records unbind_route calls (bind_route's in .bound) instead of reaching RabbitMQ; also
    keeps certificate revocation (user deletion) off the CA."""
    calls = _RabbitCalls()
    calls.bound = []
    monkeypatch.setattr(routing, "unbind_route", lambda user_ids, partner_id: calls.append((sorted(user_ids), partner_id)))
    monkeypatch.setattr(
        routing, "bind_route", lambda user_ids, partner_id: calls.bound.append((sorted(user_ids), partner_id))
    )
    from raven.blueprints.raven_api import certificate_api

    monkeypatch.setattr(certificate_api, "revoke_user_certificates", lambda *a, **k: None)
    return calls


def test_deleting_the_last_routed_user_shares_nothing(full_app, admin, hub, no_rabbit):
    alice, plain = uid_of(full_app, "alice"), uid_of(full_app, "plain")
    put_routes(admin, PARTNER, [alice, plain])

    # Not the last one: the filter and the group stay, minus that user
    assert _delete_user(admin, "plain").json["success"]
    assert route_rows(full_app) == [(alice, PARTNER)]
    assert share_filters(hub.active, PARTNER) == {"vpn-node": ROUTED}
    assert route_group(full_app, PARTNER)[1] == [("alice", "OUT", True)]

    # The last one: no routes, no route group (the bridge would deliver the partner's data
    # to that empty group), and the partner's share now lets nothing through (not even events
    # the bridge still tags by the old route)
    assert _delete_user(admin, "alice").json["success"]
    assert route_rows(full_app) == []
    assert route_group(full_app, PARTNER) == (None, [])
    assert share_filters(hub.active, PARTNER) == {"vpn-node": LEFT_OVER}


def test_deleting_the_last_routed_user_with_the_hub_down(full_app, admin, hub, no_rabbit, caplog):
    import logging

    alice = uid_of(full_app, "alice")
    put_routes(admin, PARTNER, [alice])
    hub.down = True
    with caplog.at_level(logging.ERROR):
        r = _delete_user(admin, "alice")
    assert r.json["success"]
    assert route_rows(full_app) == [] and route_group(full_app, PARTNER) == (None, [])
    assert any("update the share setting" in rec.getMessage() for rec in caplog.records)

    # The filter left behind shares nothing, which is what a partner nobody is routed to
    # does anyway: not a problem ...
    hub.down = False
    assert share_filters(hub.active, PARTNER) == {"vpn-node": ROUTED}
    partner = next(p for p in admin.get("/api/fedhub/overview").json["partners"] if p["id"] == PARTNER)
    assert partner["routed_users"] == 0 and "filter_not_all_groups" not in partner["problems"]
    # ... and the next routing change for it adds the marker block
    assert put_routes(admin, PARTNER, []).status_code == 200
    assert share_filters(hub.active, PARTNER) == {"vpn-node": LEFT_OVER}


def test_put_unbinds_removed_users_live(full_app, admin, hub, no_rabbit):
    alice, plain = uid_of(full_app, "alice"), uid_of(full_app, "plain")
    put_routes(admin, PARTNER, [alice, plain])
    put_routes(admin, PARTNER, [alice])
    put_routes(admin, PARTNER, [])
    assert no_rabbit == [([], PARTNER), ([plain], PARTNER), ([alice], PARTNER)]
    # ... and binds added users live, only the ones just added
    assert no_rabbit.bound == [([alice, plain], PARTNER), ([], PARTNER), ([], PARTNER)]
    # A failed change unbinds and binds nobody
    put_routes(admin, PARTNER, [alice])
    assert no_rabbit.bound[-1] == ([alice], PARTNER)
    hub.fail_once["GET /activateFederationPolicy"] = 500
    assert put_routes(admin, PARTNER, []).status_code == 502
    assert no_rabbit[-1] == ([], PARTNER) and no_rabbit.bound[-1] == ([alice], PARTNER)
    # The bridge is told after each change that went through, not after the failed one
    assert len(hub.routes_changed) == 4


def test_unbind_route_unbinds_each_device_on_its_own_channel(full_app, monkeypatch):
    import pika

    from raven.models.EUD import EUD

    log = []

    class Channel:
        is_open = True

        def queue_declare(self, queue, passive=False):
            if queue == "gone":
                raise RuntimeError("NOT_FOUND")
            log.append(("declare", queue, passive))

        def queue_unbind(self, exchange, queue, routing_key):
            log.append(("unbind", exchange, queue, routing_key))

        def close(self):
            log.append(("close",))

    class Connection:
        def __init__(self, params):
            pass

        def channel(self):
            return Channel()

        def close(self):
            log.append(("closed",))

    monkeypatch.setattr(pika, "BlockingConnection", Connection)
    alice = uid_of(full_app, "alice")
    with full_app.app_context():
        db.session.add_all([EUD(uid="gone", user_id=alice), EUD(uid="here", user_id=alice)])
        db.session.commit()
        assert routing.unbind_route([alice], PARTNER) is True
    assert ("unbind", "groups", "here", f"{TOKEN}.OUT") in log
    assert not any(e[0] == "unbind" and e[2] == "gone" for e in log)
    assert log[-1] == ("closed",)


def test_removing_partner_unbinds_its_routed_users(full_app, admin, hub, no_rabbit):
    alice = uid_of(full_app, "alice")
    put_routes(admin, PARTNER, [alice])
    assert admin.delete(f"/api/fedhub/partners/{PARTNER}?keep_ca=1").status_code == 200
    # Re-adding the same CA later brings back the same route token
    assert no_rabbit[-1] == ([alice], PARTNER)
    assert len(hub.routes_changed) == 2  # the PUT and the removal


def _rename_vpn_partner(monkeypatch, old_id, new_id):
    real = fp.update_partner

    def renaming(policy, own, partner_id, changes):
        policy, pid = real(policy, own, partner_id, changes)
        for entity in fp.entities(policy):
            if entity.get("name") == old_id:
                entity["name"] = new_id
        return policy, new_id

    monkeypatch.setattr(fp, "update_partner", renaming)


def test_partner_id_change_moves_connected_devices_to_the_new_token(full_app, admin, hub, no_rabbit, monkeypatch):
    old_id = "VPN Server_7399fa0c-cbaa-40b6-9c3c-3184959715e5"
    new_id = "VPN Server_renamed"
    alice, bob = uid_of(full_app, "alice"), uid_of(full_app, "bob")
    put_routes(admin, old_id, [alice, bob])
    before = len(hub.routes_changed)
    _rename_vpn_partner(monkeypatch, old_id, new_id)
    assert admin.patch(f"/api/fedhub/partners/{old_id}", json={"enabled": True}).status_code == 200
    assert no_rabbit[-1] == ([alice, bob], old_id)
    assert no_rabbit.bound[-1] == ([alice, bob], new_id)
    assert len(hub.routes_changed) == before + 1


def test_partner_change_without_new_id_rebinds_nobody(full_app, admin, hub, no_rabbit):
    alice = uid_of(full_app, "alice")
    put_routes(admin, PARTNER, [alice])
    calls, bound, changed = list(no_rabbit), list(no_rabbit.bound), len(hub.routes_changed)
    assert admin.patch(f"/api/fedhub/partners/{PARTNER}", json={"enabled": True}).status_code == 200
    assert (list(no_rabbit), no_rabbit.bound, len(hub.routes_changed)) == (calls, bound, changed)


def test_failed_partner_id_change_rebinds_nobody(full_app, admin, hub, no_rabbit, monkeypatch):
    old_id = "VPN Server_7399fa0c-cbaa-40b6-9c3c-3184959715e5"
    put_routes(admin, old_id, [uid_of(full_app, "alice")])
    calls, bound = list(no_rabbit), list(no_rabbit.bound)
    _rename_vpn_partner(monkeypatch, old_id, "VPN Server_renamed")
    hub.fail_once["GET /activateFederationPolicy"] = 500
    assert admin.patch(f"/api/fedhub/partners/{old_id}", json={"enabled": True}).status_code == 502
    assert (list(no_rabbit), no_rabbit.bound) == (calls, bound)


def test_put_succeeds_with_rabbitmq_down(full_app, admin, hub, monkeypatch, caplog):
    """The routes and the hub are already changed when the devices are told: RabbitMQ being
    down only means they pick it up when they reconnect."""
    import logging

    import pika

    from raven import fedhub_bridge_control
    from raven.models.EUD import EUD

    def down(params):
        raise pika.exceptions.AMQPConnectionError("down")

    monkeypatch.setattr(pika, "BlockingConnection", down)
    monkeypatch.setattr(fedhub_bridge_control, "_connection", down)
    # The real notify (the hub fixture records instead), so its failure is covered too
    monkeypatch.setattr(fedhub_bridge_control, "notify_routes_changed", _REAL_NOTIFY)
    alice, plain = uid_of(full_app, "alice"), uid_of(full_app, "plain")
    with full_app.app_context():
        db.session.add_all([EUD(uid="alice-phone", user_id=alice), EUD(uid="plain-phone", user_id=plain)])
        db.session.commit()
    with caplog.at_level(logging.WARNING):
        r = put_routes(admin, PARTNER, [alice, plain])
        assert r.status_code == 200, r.json
        assert put_routes(admin, PARTNER, [alice]).status_code == 200
    assert route_rows(full_app) == [(alice, PARTNER)]
    assert share_filters(hub.active, PARTNER) == {"vpn-node": ROUTED}
    messages = [rec.getMessage() for rec in caplog.records]
    assert any("couldn't ask connected devices to bind" in m for m in messages)
    assert any("couldn't reach RabbitMQ to unbind" in m for m in messages)
    assert any("couldn't tell the bridge" in m for m in messages)


def test_bridge_drops_its_route_caches_when_told():
    """The bridge side of notify_routes_changed: the control loop's "routes_changed" runs the
    listeners the bridge registered (FigFederateClient.invalidate_routing_caches)."""
    import json
    import threading

    from raven import fedhub_bridge_control as ctl
    from raven.controllers import federation_hub_daemon as fhd

    bridge = object.__new__(fhd.FigFederateClient)
    with fhd.FigFederateClient._routing_lock:
        bridge._routing_cache("_routes_by_uid")["uid-1"] = (time.monotonic(), ["raven-route-x"])
        bridge._routing_cache("_partner_ids").update(at=time.monotonic(), ok=True, by_server={"s": "p"})
    bridge._local_groups, bridge._local_groups_at = {"Fed"}, time.monotonic()

    exits = []

    class Method:
        delivery_tag = 1

    class Channel:
        def queue_declare(self, **kwargs):
            raise AssertionError("not used")

        def consume(self, queue):
            yield (Method(), None, json.dumps({"action": "routes_changed"}).encode())
            yield (Method(), None, json.dumps({"action": "restart"}).encode())

        def basic_ack(self, tag):
            pass

    class Connection:
        def channel(self):
            return Channel()

        def close(self):
            pass

    listeners = list(ctl._routes_changed_listeners)
    try:
        ctl.on_routes_changed(bridge.invalidate_routing_caches)
        original = ctl._connection, ctl.declare
        ctl._connection, ctl.declare = (lambda cfg: Connection()), (lambda channel: 1)
        try:
            t = threading.Thread(target=ctl.run_control_loop, args=({}, exits.append), daemon=True)
            t.start()
            t.join(5)
        finally:
            ctl._connection, ctl.declare = original
    finally:
        ctl._routes_changed_listeners[:] = listeners
    assert exits == [ctl.RESTART_EXIT_CODE]
    assert bridge.__dict__["_routes_by_uid"] == {}
    assert bridge.__dict__["_partner_ids"]["at"] is None
    assert bridge.__dict__["_partner_ids"]["by_server"] == {"s": "p"}  # server ids learnt are kept
    assert bridge._local_groups_at == 0.0


def test_notify_routes_changed_only_when_a_bridge_listens(monkeypatch):
    from raven import fedhub_bridge_control as ctl

    sent = []

    class Channel:
        def basic_publish(self, exchange, routing_key, body):
            sent.append((exchange, routing_key, body))

    class Connection:
        def channel(self):
            return Channel()

        def close(self):
            pass

    monkeypatch.setattr(ctl, "_connection", lambda cfg: Connection())
    monkeypatch.setattr(ctl, "declare", lambda channel: 0)
    assert _REAL_NOTIFY({}) is False and sent == []
    monkeypatch.setattr(ctl, "declare", lambda channel: 1)
    assert _REAL_NOTIFY({}) is True
    assert [(e, k) for e, k, _ in sent] == [("", ctl.CONTROL_QUEUE)] and b"routes_changed" in sent[0][2].encode()
