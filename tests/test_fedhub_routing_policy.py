"""Users routing across the whole hub policy (fedhub_routing.enforce_routing).

Users routing is the only way to federate. A routed user's traffic must reach ONLY the
partners it is routed to; nothing else (unrouted users, copies 2+ of an event, DMs from unrouted
users) reaches any partner; a partner with no routed users shares nothing in either direction;
and no policy write path (partner edits, the advanced editor, activating a stored policy,
Repair, a core-policy save) may undo that.

``deliveries`` below is the Federation Hub's edge filter as read from its jar
(FederationHubBrokerService.isDestinationEdgeReachableByGroupFilter): any-match, an empty
group list only passes "allGroups". It is fed the federateGroups the real bridge produces and
the policy the real enforce produces.
"""

import copy

import pytest

from raven import fedhub_partners as fp
from raven import fedhub_routing as routing
from raven.fedhub_routing import ROUTED_MARKER, route_token
from tests.test_fedhub_bridge_routing import OWNER, _bridge, _sa, _sent_groups
from tests.test_fedhub_partners import OWN, live_policy
from tests.test_fedhub_user_routes import (  # noqa: F401 (fixtures)
    PARTNER,
    admin,
    app,
    full_app,
    hub,
    no_rabbit,
    put_routes,
    uid_of,
)

MARKED = {"type": "disallowed", "allowed": [], "disallowed": [ROUTED_MARKER]}
# PARTNER's share once its last routed user went: its routed share plus the marker block
LEFT_OVER = {"type": "allowedAndDisallowed", "allowed": [route_token(PARTNER)], "disallowed": [ROUTED_MARKER]}

ROUTED_UID = "ANDROID-routed"
UNROUTED_UID = "ANDROID-unrouted"
T1, T2, T3 = "2026-11-11T07:53:00.950Z", "2026-11-11T07:54:00.950Z", "2026-11-11T07:55:00.950Z"


# --- the hub's filter, as a simulator -------------------------------------------------------


def _passes(rule, groups):
    f = (rule or {}).get("filter") or {}
    ftype = (f.get("groupsFilterType") or "allGroups").lower()
    allowed, disallowed = set(f.get("allowedGroups") or []), set(f.get("disallowedGroups") or [])
    groups = set(groups)
    if not groups:
        return ftype == "allgroups"
    if ftype == "allowed":
        return bool(groups & allowed)
    if ftype == "disallowed":
        return not groups & disallowed
    if ftype == "allowedanddisallowed":
        return bool(groups & allowed) and not groups & disallowed
    return True


def deliveries(policy, groups):
    """The partner ids an event from this hub's own node with ``groups`` reaches."""
    own = fp.own_node(policy, OWN["uid"])
    out = set()
    for entry in fp.partner_entries(policy, OWN["uid"]):
        for node in fp._entry_nodes(entry):
            rule = fp._rule(policy, own["id"], node["id"])
            if rule is not None and _passes(rule, groups):
                out.add(entry["id"])
    return out


def three_partners():
    """live_policy's two partners (PARTNER = vpn-node, and the outgoing-only VPN Server) plus
    TAK X with an admin filter allowing only "Cyan"."""
    policy, tak = fp.add_partner(
        live_policy(), OWN, name="TAK X", kind="tak_server", direction="they_dial",
        ca_uid="CN=X-abc", share={"type": "allowed", "allowed": ["Cyan"], "disallowed": []},
    )
    ids = [e["id"] for e in fp.partner_entries(policy, OWN["uid"])]
    vpn_out = next(i for i in ids if i.startswith("VPN Server_"))
    return policy, vpn_out, tak


def raw_share(policy, partner_id):
    own = fp.own_node(policy, OWN["uid"])
    entry = fp.find_entry(policy, OWN["uid"], partner_id)
    return [fp.filter_from_rule(fp._rule(policy, own["id"], n["id"])) for n in fp._entry_nodes(entry)]


# --- pure helpers ------------------------------------------------------------------------------


def test_marker_is_reserved_but_not_a_partner_token():
    assert routing.is_route_token(ROUTED_MARKER)
    assert not routing.is_partner_token(ROUTED_MARKER)
    assert routing.is_partner_token(route_token("x"))
    assert not routing.is_partner_token("raven-route-ABCDEF123456")


@pytest.mark.parametrize("spec", [
    {"type": "allGroups", "allowed": [], "disallowed": []},
    {"type": "allowed", "allowed": ["X"], "disallowed": []},
    {"type": "disallowed", "allowed": [], "disallowed": ["Y"]},
    {"type": "allowedAndDisallowed", "allowed": ["X"], "disallowed": ["Y"]},
])
def test_marker_round_trip(spec):
    marked = routing.with_marker(spec)
    assert ROUTED_MARKER in marked["disallowed"]
    assert routing.without_marker(marked) == spec
    assert routing.with_marker(marked) == marked


def test_marker_merges_with_admin_filters():
    assert routing.with_marker(fp.ALL_GROUPS) == {"type": "disallowed", "allowed": [], "disallowed": [ROUTED_MARKER]}
    assert routing.with_marker({"type": "allowed", "allowed": ["X"], "disallowed": []}) == {
        "type": "allowedAndDisallowed", "allowed": ["X"], "disallowed": [ROUTED_MARKER]}
    assert routing.with_marker({"type": "disallowed", "allowed": [], "disallowed": ["Y"]})["disallowed"] == [
        "Y", ROUTED_MARKER]


def test_no_routes_still_blocks_the_marker():
    # With no routes the admin's filters stay, plus the marker block: nothing the bridge sends
    # (every event carries ROUTED_MARKER) reaches any partner
    policy, vpn_out, tak = three_partners()
    marked, changed = routing.enforce_routing(policy, OWN["uid"], set())
    assert changed
    assert raw_share(marked, PARTNER) == [MARKED]
    assert raw_share(marked, vpn_out) == [MARKED]
    assert raw_share(marked, tak) == [
        {"type": "allowedAndDisallowed", "allowed": ["Cyan"], "disallowed": [ROUTED_MARKER]}]
    assert deliveries(marked, ["Cyan", route_token(PARTNER), ROUTED_MARKER]) == set()
    again, changed = routing.enforce_routing(marked, OWN["uid"], set())
    assert not changed and again == marked
    # Orphan routes (partners not in the policy) don't count
    same, _ = routing.enforce_routing(policy, OWN["uid"], {"gone"})
    assert same == marked
    # Nothing to flag: no routes, no drift (whether or not the marker is there yet)
    assert routing.share_drift(marked, OWN["uid"], set()) == set()
    assert routing.share_drift(policy, OWN["uid"], set()) == set()


def test_enforce_routes_and_marks_then_unwinds():
    policy, vpn_out, tak = three_partners()
    routed, changed = routing.enforce_routing(policy, OWN["uid"], {PARTNER})
    assert changed
    assert raw_share(routed, PARTNER) == [routing.routed_share(PARTNER)]
    assert raw_share(routed, vpn_out) == [{"type": "disallowed", "allowed": [], "disallowed": [ROUTED_MARKER]}]
    assert raw_share(routed, tak) == [
        {"type": "allowedAndDisallowed", "allowed": ["Cyan"], "disallowed": [ROUTED_MARKER]}]
    again, changed = routing.enforce_routing(routed, OWN["uid"], {PARTNER})
    assert not changed and again == routed
    assert routing.share_drift(routed, OWN["uid"], {PARTNER}) == set()
    # Last route gone: the marker stays blocked everywhere and PARTNER's routed share isn't
    # relaxed (it gains the block), so events still tagged by the old route reach nobody
    back, changed = routing.enforce_routing(routed, OWN["uid"], set())
    assert changed
    assert raw_share(back, PARTNER) == [LEFT_OVER]
    assert raw_share(back, vpn_out) == raw_share(routed, vpn_out)
    assert raw_share(back, tak) == raw_share(routed, tak)
    assert deliveries(back, ["Cyan", route_token(PARTNER), ROUTED_MARKER]) == set()
    assert deliveries(back, [route_token(PARTNER), ROUTED_MARKER]) == set()
    assert routing.enforce_routing(back, OWN["uid"], set()) == (back, False)
    assert routing.share_drift(back, OWN["uid"], set()) == set()
    # ... and a left-over routed share isn't drift while other partners have routes either
    other, _ = routing.enforce_routing(back, OWN["uid"], {tak})
    assert raw_share(other, PARTNER) == [LEFT_OVER]
    assert routing.share_drift(other, OWN["uid"], {tak}) == set()
    # Routing users to it again puts its routed share back
    rerouted, _ = routing.enforce_routing(back, OWN["uid"], {PARTNER})
    assert rerouted == routed


def test_enforce_without_own_node_is_a_no_op():
    policy, _, _ = three_partners()
    policy["policy"]["entities"] = [e for e in policy["policy"]["entities"] if e["id"] != "own-node"]
    same, changed = routing.enforce_routing(policy, OWN["uid"], {PARTNER})
    assert not changed and same == policy


# --- who an event reaches (bridge + enforce + the hub's filter) --------------------------------


def _send(bridge, uid, group, t):
    before = len(bridge._outbound_queue.queue)
    bridge._on_outbound_message(_sa(uid, t), group)
    return [list(e.federateGroups) for e in list(bridge._outbound_queue.queue)[before:]]


def test_routed_users_reach_only_their_partners(monkeypatch):
    policy, vpn_out, tak = three_partners()
    enforced, _ = routing.enforce_routing(policy, OWN["uid"], {PARTNER})
    bridge = _bridge(monkeypatch, routes={ROUTED_UID: [PARTNER]})

    # Routed user: copy 1 (first group) reaches its partner only; copy 2 isn't sent at all
    (first,) = _send(bridge, ROUTED_UID, "Cyan", T1)
    assert first == ["Cyan", route_token(PARTNER), ROUTED_MARKER]
    assert deliveries(enforced, first) == {PARTNER}
    assert _send(bridge, ROUTED_UID, "Fed", T1) == []

    # Routed user's direct message: its partner only, and no group name
    bridge._on_dm_message({"uid": ROUTED_UID, "cot": "<event/>", "user_id": OWNER}, "BRAVO")
    (routed_dm,) = _sent_groups(bridge)[-1:]
    assert routed_dm == [route_token(PARTNER), ROUTED_MARKER]
    assert deliveries(enforced, routed_dm) == {PARTNER}


def test_unrouted_users_reach_nobody(monkeypatch):
    policy, vpn_out, tak = three_partners()
    enforced, _ = routing.enforce_routing(policy, OWN["uid"], {PARTNER})
    bridge = _bridge(monkeypatch, routes={ROUTED_UID: [PARTNER]})
    # Not even TAK X, whose admin filter allows Cyan, nor the partners without routed users
    for group, t in (("Cyan", T1), ("Fed", T2), ("__ANON__", T3)):
        assert _send(bridge, UNROUTED_UID, group, t) == []
    bridge._on_dm_message({"uid": UNROUTED_UID, "cot": "<event/>", "user_id": OWNER}, "BRAVO")
    assert _sent_groups(bridge) == []


def test_routed_user_only_in_anon_reaches_its_partners(monkeypatch):
    policy, vpn_out, tak = three_partners()
    enforced, _ = routing.enforce_routing(policy, OWN["uid"], {PARTNER})
    bridge = _bridge(monkeypatch, routes={ROUTED_UID: [PARTNER]})
    (anon,) = _send(bridge, ROUTED_UID, "__ANON__", T3)
    assert anon == [route_token(PARTNER), ROUTED_MARKER]
    assert deliveries(enforced, anon) == {PARTNER}
    # Only once per event
    assert _send(bridge, ROUTED_UID, "__ANON__", T3) == []
    assert _send(bridge, ROUTED_UID, "Cyan", T3) == []


def test_zero_routes_shares_nothing(monkeypatch):
    policy, vpn_out, tak = three_partners()
    enforced, changed = routing.enforce_routing(policy, OWN["uid"], set())
    assert changed and deliveries(enforced, [ROUTED_MARKER]) == set()
    bridge = _bridge(monkeypatch, routes={})
    for uid in (UNROUTED_UID, ROUTED_UID, "raven-federate"):
        for group, t in (("Cyan", T1), ("Fed", T2), ("__ANON__", T3)):
            assert _send(bridge, uid, group, t) == []
        bridge._on_dm_message({"uid": uid, "cot": "<event/>", "user_id": OWNER}, "BRAVO")
    assert _sent_groups(bridge) == []


# --- inbound: only from a partner with routed users, only to them ----------------------------


def _inbound_chain(app, monkeypatch, bridge, federated_event):
    """Runs an inbound event through the bridge and, if it publishes anything, cot_parser.
    Returns (what cot_parser published, what the bridge put on the dms exchange, stored)."""
    from tests.test_fedhub_bridge_routing import Channel
    from tests.test_fedhub_route_delivery import _AckChannel, _controller, _Delivery

    dms = Channel()
    bridge._handle_federated_event(federated_event, dms)
    controller = _controller(app)
    stored = []
    monkeypatch.setattr(controller, "insert_cot", lambda *a: stored.append(a) or None)
    for message in bridge.published:
        controller.on_message(_AckChannel(), _Delivery(), None, message.encode())
    return controller.rabbit_channel.published, dms.published, stored


def _event(groups, provenance, other=""):
    from tests.test_fedhub_bridge_routing import _inbound

    return _inbound(groups, provenance=provenance, other=other)


def _dest_chat(to):
    return (
        '<event version="2.0" uid="GeoChat.REMOTE.x" type="b-t-f" how="h-g-i-g-o" time="{t}" '
        'start="{t}" stale="{t}"><point lat="0" lon="0" hae="0" ce="9" le="9"/><detail>'
        '<__chat chatroom="x" id="x" senderCallsign="REMOTE"/><remarks>hi</remarks>'
        '<marti><dest callsign="{to}"/></marti></detail></event>'
    ).format(t=T1, to=to)


def test_inbound_from_an_unrouted_partner_reaches_nobody(app, monkeypatch):
    from tests.test_fedhub_bridge_routing import PARTNER_A, SERVER_B, _bridge as bridge_for

    bridge = bridge_for(monkeypatch, routes={"ALPHA": [PARTNER_A]}, local_groups=("Cyan", route_token(PARTNER_A)))
    published, dms, stored = _inbound_chain(app, monkeypatch, bridge, _event(["Cyan"], (SERVER_B,)))
    assert (published, dms, stored) == ([], [], [])
    # Its direct messages, Raven's (RAWDM) and a TAK Server's (<dest>), too
    from raven.controllers import federation_hub_daemon as fhd

    rawdm = _event(["Cyan"], (SERVER_B,), other=fhd._DM_MARKER + "ALPHA\x00<event/>")
    assert _inbound_chain(app, monkeypatch, bridge, rawdm) == ([], [], [])
    monkeypatch.setattr(fhd, "geoevent_to_cot_xml", lambda geo: _dest_chat("ALPHA"))
    assert _inbound_chain(app, monkeypatch, bridge, _event(["Cyan"], (SERVER_B,))) == ([], [], [])


def test_inbound_from_an_unidentified_partner_reaches_nobody(app, monkeypatch):
    from tests.test_fedhub_bridge_routing import PARTNER_A, _bridge as bridge_for

    bridge = bridge_for(monkeypatch, routes={"ALPHA": [PARTNER_A]}, local_groups=("Cyan", route_token(PARTNER_A)))
    for provenance in (("stranger-QQQQQQQQ",), ()):
        assert _inbound_chain(app, monkeypatch, bridge, _event(["Cyan"], provenance)) == ([], [], [])

    def down():
        raise ConnectionError("hub down")

    monkeypatch.setattr(bridge, "_fetch_partner_ids_by_server", down)
    bridge._routing_cache("_partner_ids").clear()
    from tests.test_fedhub_bridge_routing import SERVER_A

    assert _inbound_chain(app, monkeypatch, bridge, _event(["Cyan"], (SERVER_A,))) == ([], [], [])


def test_inbound_with_zero_routes_reaches_nobody(app, monkeypatch):
    from tests.test_fedhub_bridge_routing import SERVER_A, _bridge as bridge_for

    bridge = bridge_for(monkeypatch, local_groups=("Cyan", "Fed"))
    assert _inbound_chain(app, monkeypatch, bridge, _event(["Cyan", "Fed"], (SERVER_A,))) == ([], [], [])


def test_inbound_from_a_routed_partner_reaches_its_route_group_only(app, monkeypatch):
    from tests.test_fedhub_bridge_routing import PARTNER_A, SERVER_A, _bridge as bridge_for

    token = route_token(PARTNER_A)
    bridge = bridge_for(monkeypatch, routes={"ALPHA": [PARTNER_A]}, local_groups=("Cyan", token))
    published, dms, stored = _inbound_chain(app, monkeypatch, bridge, _event(["Cyan", "__ANON__"], (SERVER_A,)))
    assert published == [("groups", f"{token}.OUT")] and dms == [] and len(stored) == 1


def test_inbound_with_no_target_groups_is_not_routed_by_cot_parser(app, monkeypatch):
    # Whatever reaches cot_parser marked federated without a route group (no target groups,
    # rejected ones, or the "Server" account) is neither stored nor delivered: no __ANON__ or
    # Server-account fallback
    import json

    from tests.test_fedhub_route_delivery import _AckChannel, _controller, _Delivery, _team_chat

    controller = _controller(app)
    stored = []
    monkeypatch.setattr(controller, "insert_cot", lambda *a: stored.append(a) or None)
    for extra in ({"target_groups": []}, {"target_groups": None}, {"target_groups": [], "target_groups_rejected": True}):
        body = {"uid": "REMOTE-1", "cot": str(_team_chat()), "user_id": None, "federated_from": "p"} | extra
        controller.on_message(_AckChannel(), _Delivery(), None, json.dumps(body).encode())
    assert stored == [] and controller.rabbit_channel.published == []


# --- every policy write path keeps routing ---------------------------------------------------


VPN_OUT = "VPN Server_7399fa0c-cbaa-40b6-9c3c-3184959715e5"


def _route_alice(full_app, admin, hub):
    assert put_routes(admin, PARTNER, [uid_of(full_app, "alice")]).status_code == 200
    assert raw_share(hub.active, PARTNER) == [routing.routed_share(PARTNER)]
    assert raw_share(hub.active, VPN_OUT) == [MARKED]


def test_routing_marks_other_partners_and_hides_it(full_app, admin, hub, no_rabbit):
    _route_alice(full_app, admin, hub)
    overview = admin.get("/api/fedhub/overview").json
    vpn_out = next(p for p in overview["partners"] if p["id"] == VPN_OUT)
    assert vpn_out["share"] == fp.ALL_GROUPS
    assert "filter_not_all_groups" not in vpn_out["problems"]
    assert routing.ROUTING_DRIFT not in vpn_out["problems"]
    # The partner editor saves the admin's own filter; the marker is merged back in
    r = admin.patch(f"/api/fedhub/partners/{VPN_OUT}", json={"share": {"type": "allowed", "allowed": ["Ops"]}})
    assert r.status_code == 200, r.json
    assert r.json["share"] == {"type": "allowed", "allowed": ["Ops"], "disallowed": []}
    assert raw_share(hub.active, VPN_OUT) == [
        {"type": "allowedAndDisallowed", "allowed": ["Ops"], "disallowed": [ROUTED_MARKER]}]
    routes = admin.get("/api/fedhub/user_routes").json
    assert next(p for p in routes["partners"] if p["id"] == VPN_OUT)["share"]["type"] == "allowed"
    # Last routed user gone: every marker stays and PARTNER isn't opened up
    assert put_routes(admin, PARTNER, []).status_code == 200
    assert raw_share(hub.active, VPN_OUT) == [
        {"type": "allowedAndDisallowed", "allowed": ["Ops"], "disallowed": [ROUTED_MARKER]}]
    assert raw_share(hub.active, PARTNER) == [LEFT_OVER]


def test_advanced_save_and_activate_keeps_routing(full_app, admin, hub, no_rabbit):
    _route_alice(full_app, admin, hub)
    r = admin.post("/api/fedhub/policy?activate=1", json=live_policy())
    assert r.status_code == 200, r.json
    assert raw_share(hub.active, PARTNER) == [routing.routed_share(PARTNER)]
    assert raw_share(hub.active, VPN_OUT) == [MARKED]


def test_advanced_save_only_keeps_routing(full_app, admin, hub, no_rabbit):
    _route_alice(full_app, admin, hub)
    other = dict(live_policy(), name="Draft")
    assert admin.post("/api/fedhub/policy", json=other).status_code == 200
    assert raw_share(hub.policies["Draft"], VPN_OUT) == [MARKED]


def test_activating_a_stored_policy_keeps_routing(full_app, admin, hub, no_rabbit):
    _route_alice(full_app, admin, hub)
    hub.policies["Old"] = dict(live_policy(), name="Old")
    r = admin.post("/api/fedhub/federations/Old/activate")
    assert r.status_code == 200, r.json
    assert hub.active["name"] == "Old"
    assert raw_share(hub.active, PARTNER) == [routing.routed_share(PARTNER)]
    assert raw_share(hub.active, VPN_OUT) == [MARKED]


def test_core_policy_save_keeps_routing(full_app, admin, hub, no_rabbit, monkeypatch):
    _route_alice(full_app, admin, hub)
    sent = []
    route = hub.route

    def capture(method, path, kwargs):
        if path == "/saveFederationCorePolicy":
            sent.append(copy.deepcopy(kwargs["json"]))
            from tests.test_fedhub_partners import FakeResponse

            return FakeResponse(200, kwargs["json"])
        return route(method, path, kwargs)

    monkeypatch.setattr(hub, "route", capture)
    assert admin.post("/api/fedhub/policy/core", json=live_policy()).status_code == 200
    assert raw_share(sent[0], PARTNER) == [routing.routed_share(PARTNER)]
    assert raw_share(sent[0], VPN_OUT) == [MARKED]


def test_removing_the_routed_partner_keeps_the_others_marked(full_app, admin, hub, no_rabbit):
    _route_alice(full_app, admin, hub)
    assert admin.delete(f"/api/fedhub/partners/{PARTNER}?keep_ca=1").status_code == 200
    assert raw_share(hub.active, VPN_OUT) == [MARKED]


def test_removing_the_last_route_leaks_to_no_partner(full_app, admin, hub, no_rabbit):
    # The bridge may still tag alice's events by her old route for a while (route cache,
    # outbound queue): with no routes left, the policy the hub has must still deliver them
    # to nobody
    _route_alice(full_app, admin, hub)
    old_tags = ["Cyan", route_token(PARTNER), ROUTED_MARKER]
    assert deliveries(hub.active, old_tags) == {PARTNER}
    assert put_routes(admin, PARTNER, []).status_code == 200
    assert raw_share(hub.active, PARTNER) == [LEFT_OVER]
    assert raw_share(hub.active, VPN_OUT) == [MARKED]
    assert deliveries(hub.active, old_tags) == set()
    overview = admin.get("/api/fedhub/overview").json
    assert all(routing.ROUTING_DRIFT not in p["problems"] for p in overview["partners"])
    assert admin.post("/api/fedhub/repair").json["changed"] is False


def test_deleting_the_last_routed_user_leaks_to_no_partner(full_app, admin, hub, no_rabbit):
    from tests.test_fedhub_user_routes import _delete_user

    _route_alice(full_app, admin, hub)
    old_tags = [route_token(PARTNER), ROUTED_MARKER]
    assert _delete_user(admin, "alice").json["success"]
    assert raw_share(hub.active, PARTNER) == [LEFT_OVER]
    assert raw_share(hub.active, VPN_OUT) == [MARKED]
    assert deliveries(hub.active, old_tags) == set()
    overview = admin.get("/api/fedhub/overview").json
    assert all(routing.ROUTING_DRIFT not in p["problems"] for p in overview["partners"])


def test_edits_outside_raven_are_flagged_and_repaired(full_app, admin, hub, no_rabbit):
    _route_alice(full_app, admin, hub)
    # Someone resets the share rule in the hub's own console
    edited = copy.deepcopy(hub.active)
    own = fp.own_node(edited, OWN["uid"])
    fp.set_rule(edited, own, fp.find_node(edited, "vpn-out"), fp.ALL_GROUPS)
    hub.active = copy.deepcopy(edited)
    hub.policies[edited["name"]] = copy.deepcopy(edited)

    overview = admin.get("/api/fedhub/overview").json
    vpn_out = next(p for p in overview["partners"] if p["id"] == VPN_OUT)
    assert routing.ROUTING_DRIFT in vpn_out["problems"]
    assert routing.ROUTING_DRIFT not in next(p for p in overview["partners"] if p["id"] == PARTNER)["problems"]
    checks = {c["code"]: c for c in admin.get(f"/api/fedhub/partners/{VPN_OUT}/check").json}
    assert checks[routing.ROUTING_DRIFT]["level"] == "warning"

    r = admin.post("/api/fedhub/repair")
    assert r.status_code == 200 and r.json["changed"] is True
    assert raw_share(hub.active, VPN_OUT) == [MARKED]
    overview = admin.get("/api/fedhub/overview").json
    assert all(routing.ROUTING_DRIFT not in p["problems"] for p in overview["partners"])
    assert admin.post("/api/fedhub/repair").json["changed"] is False


def test_next_routing_save_fixes_drift(full_app, admin, hub, no_rabbit):
    _route_alice(full_app, admin, hub)
    edited = copy.deepcopy(hub.active)
    own = fp.own_node(edited, OWN["uid"])
    fp.set_rule(edited, own, fp.find_node(edited, "vpn-node"), fp.ALL_GROUPS)
    hub.active = copy.deepcopy(edited)
    hub.policies[edited["name"]] = copy.deepcopy(edited)
    assert put_routes(admin, PARTNER, [uid_of(full_app, "alice")]).status_code == 200
    assert raw_share(hub.active, PARTNER) == [routing.routed_share(PARTNER)]


def test_new_partner_gets_the_admins_filter_plus_the_marker(full_app, admin, hub, no_rabbit):
    from tests.test_fedhub_partners import post_partner, tak_uid

    _route_alice(full_app, admin, hub)
    r = post_partner(admin, share='{"type": "allowed", "allowed": ["Ops"]}')
    assert r.status_code == 201, r.json
    assert r.json["share"] == {"type": "allowed", "allowed": ["Ops"], "disallowed": []}
    assert raw_share(hub.active, tak_uid()) == [
        {"type": "allowedAndDisallowed", "allowed": ["Ops"], "disallowed": [ROUTED_MARKER]}]


def test_leftover_routes_dont_route_a_new_partner(full_app, admin, hub, no_rabbit):
    from raven.extensions import db
    from tests.test_fedhub_partners import post_partner, tak_uid

    _route_alice(full_app, admin, hub)
    with full_app.app_context():
        routing.set_partner_routes(tak_uid(), [uid_of(full_app, "plain")])
        db.session.commit()
    r = post_partner(admin)
    assert r.status_code == 201, r.json
    assert raw_share(hub.active, tak_uid()) == [MARKED]


def test_enforce_current_changes_nothing_without_a_database():
    policy, _, _ = three_partners()
    routed, _ = routing.enforce_routing(policy, OWN["uid"], {PARTNER})
    same, changed = routing.enforce_current(routed, OWN["uid"])
    assert not changed and same == routed


# --- the old "Fed group" is retired once, by migration c5f1a7d93e20 -------------------------------


def _legacy_fed_group(app, name="Fed group", group_type="SYSTEM"):
    """The old Federation Hub group with a member (the Server account, IN), a mission and a
    data package shared with it. Returns its id."""
    import datetime

    from raven.extensions import db
    from raven.models.DataPackage import DataPackage
    from raven.models.DataPackageGroup import DataPackageGroup
    from raven.models.Group import Group
    from raven.models.GroupMission import GroupMission
    from raven.models.GroupUser import GroupUser
    from raven.models.Mission import Mission
    from raven.models.user import User

    with app.app_context():
        group = Group()
        group.name = name
        group.type = group_type
        group.bitpos = group.get_next_bitpos()
        db.session.add(group)
        user = User(username="Server", email="server@example.com", password="x", active=False)
        user.fs_uniquifier = "server-account"
        db.session.add(user)
        db.session.add(Mission(name="shared-mission", guid="shared-guid", tool="public"))
        package = DataPackage(
            filename="p.zip", hash="h-fed", mime_type="application/zip", size=1,
            submission_time=datetime.datetime(2026, 1, 1),
        )
        db.session.add(package)
        db.session.flush()
        db.session.add(GroupUser(user_id=user.id, group_id=group.id, direction="IN"))
        db.session.add(GroupMission(mission_name="shared-mission", group_id=group.id))
        db.session.add(DataPackageGroup(data_package_id=package.id, group_id=group.id))
        db.session.commit()
        return group.id


def _links(app, group_id):
    from raven.extensions import db
    from raven.models.DataPackageGroup import DataPackageGroup
    from raven.models.Group import Group
    from raven.models.GroupMission import GroupMission
    from raven.models.GroupUser import GroupUser

    with app.app_context():
        return (
            db.session.get(Group, group_id) is not None,
            db.session.query(GroupUser).filter_by(group_id=group_id).count(),
            db.session.query(GroupMission).filter_by(group_id=group_id).count(),
            db.session.query(DataPackageGroup).filter_by(group_id=group_id).count(),
        )



def _migration(name="c5f1a7d93e20_federation_user_routes"):
    import importlib.util
    import os

    import raven

    path = os.path.join(os.path.dirname(raven.__file__), "migrations", "versions", f"{name}.py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _add_member(app, group_id, username, directions=("IN", "OUT")):
    from raven.extensions import db
    from raven.models.GroupUser import GroupUser
    from raven.models.user import User

    with app.app_context():
        user = User(username=username, email=f"{username}@example.com", password="x", active=True)
        user.fs_uniquifier = f"u-{username}"
        db.session.add(user)
        db.session.flush()
        for direction in directions:
            db.session.add(GroupUser(user_id=user.id, group_id=group_id, direction=direction, enabled=True))
        db.session.commit()
        return user.id


def _group(name):
    """A SYSTEM group (inside an app context), committed."""
    from raven.extensions import db
    from raven.models.Group import Group

    group = Group()
    group.name = name
    group.type = "SYSTEM"
    group.bitpos = group.get_next_bitpos()
    db.session.add(group)
    db.session.commit()
    return group


def _retire(app):
    """Runs the migration's one-time step on the app's (already migrated) database, inside the
    app context as the server's own upgrade at startup does."""
    from raven.extensions import db

    with app.app_context():
        with db.engine.begin() as conn:
            return _migration().retire_federate_group(conn)


def test_migration_retires_the_fed_group_and_its_links(app):
    from raven.extensions import db
    from raven.models.GroupUser import GroupUser

    group_id = _legacy_fed_group(app)
    with app.app_context():
        ops_id = _group("Ops").id
    # A member with another group of their own loses nothing by its going
    mixed = _add_member(app, group_id, "mixed")
    with app.app_context():
        for direction in ("IN", "OUT"):
            db.session.add(GroupUser(user_id=mixed, group_id=ops_id, direction=direction, enabled=True))
        db.session.commit()
    assert _links(app, group_id) == (True, 3, 1, 1)
    assert _retire(app) == "deleted"
    assert _links(app, group_id) == (False, 0, 0, 0)
    assert _links(app, ops_id)[:2] == (True, 2)
    # Once: nothing left to do
    assert _retire(app) == "none"


def test_a_fed_group_made_after_the_upgrade_survives_restarts(app):
    # The upgrade ran when the app fixture was made; a group an admin names "Fed group" now is
    # an ordinary group, and startup never touches it
    from raven.app import create_default_groups

    group_id = _legacy_fed_group(app)
    _add_member(app, group_id, "alice")
    for federating in (True, False):
        app.config["RAVEN_FEDHUB_FEDERATE_ENABLE"] = federating
        create_default_groups(app)
        assert _links(app, group_id) == (True, 3, 1, 1)


def test_migration_keeps_the_fed_group_for_members_with_no_other_group(app):
    from raven.extensions import db
    from raven.models.AuditEvent import AuditEvent
    from raven.models.Group import Group
    from raven.models.GroupUser import GroupUser

    group_id = _legacy_fed_group(app)
    with app.app_context():
        ops_id = _group("Ops").id
        _group("Fed group (removed)")
        fed = db.session.get(Group, group_id)
        fed.locked, fed.auto_join = True, True
        db.session.commit()
    # Only sends in the Fed group (it'd publish to __ANON__ without it)
    _add_member(app, group_id, "lonely-in")
    # Sends in Ops but reads only the Fed group (it'd read __ANON__ without it)
    lonely_out = _add_member(app, group_id, "lonely-out", directions=("OUT",))
    # A disabled IN membership elsewhere doesn't count as a group of their own
    lonely_disabled = _add_member(app, group_id, "lonely-disabled")
    mixed = _add_member(app, group_id, "mixed")
    with app.app_context():
        db.session.add(GroupUser(user_id=lonely_out, group_id=ops_id, direction="IN", enabled=True))
        db.session.add(GroupUser(user_id=lonely_disabled, group_id=ops_id, direction="IN", enabled=False))
        db.session.add(GroupUser(user_id=lonely_disabled, group_id=ops_id, direction="OUT", enabled=True))
        for direction in ("IN", "OUT"):
            db.session.add(GroupUser(user_id=mixed, group_id=ops_id, direction=direction, enabled=True))
        db.session.commit()

    assert _retire(app) == "Fed group (removed) 2"
    with app.app_context():
        kept = db.session.get(Group, group_id)
        assert kept.name == "Fed group (removed) 2" and kept.type == "SYSTEM"
        assert "no longer federates" in kept.description
        # Admins can regroup its members, and new accounts don't join it
        assert kept.locked is False and kept.auto_join is False
        members = sorted(
            (m.user.username, m.direction) for m in GroupUser.query.filter_by(group_id=group_id)
        )
        # Everyone keeps their memberships (they see each other as before), except the
        # Federation Hub account, which is in no group now
        assert members == sorted(
            [("lonely-in", "IN"), ("lonely-in", "OUT"), ("lonely-out", "OUT"),
             ("lonely-disabled", "IN"), ("lonely-disabled", "OUT"), ("mixed", "IN"), ("mixed", "OUT")]
        )
        audited = sorted(
            e.username for e in AuditEvent.query.filter_by(action="federate_group_kept")
        )
        assert audited == ["lonely-disabled", "lonely-in", "lonely-out"]
    assert _links(app, group_id)[2:] == (1, 1)
    # It's no longer the old group: the next run leaves it alone
    assert _retire(app) == "none"


def test_migration_never_retires_anon_a_route_name_or_an_ldap_group(app):
    from raven.models.Group import Group

    ldap_id = _legacy_fed_group(app, group_type="LDAP")
    assert _retire(app) == "none"
    assert _links(app, ldap_id)[0] is True
    with app.app_context():
        if Group.query.filter_by(name="__ANON__").one_or_none() is None:
            _group("__ANON__")
        for name in (route_token("p"), ROUTED_MARKER):
            _group(name)
    for name in ("__ANON__", route_token("p"), ROUTED_MARKER):
        app.config["RAVEN_FEDHUB_FEDERATE_GROUP"] = name
        assert _retire(app) == "none"
        with app.app_context():
            assert Group.query.filter_by(name=name).count() == 1


def test_migration_follows_a_renamed_group_setting(app, monkeypatch):
    group_id = _legacy_fed_group(app, name="Old Fed")
    _add_member(app, group_id, "alice")  # only in that group: it's kept, renamed
    # From the app running the upgrade ...
    app.config["RAVEN_FEDHUB_FEDERATE_GROUP"] = "Old Fed"
    assert _retire(app) == "Old Fed (removed)"
    # ... or, without one, from the environment
    module = _migration()
    monkeypatch.setenv("RAVEN_FEDHUB_FEDERATE_GROUP", "Old Fed (removed)")
    assert module._setting("RAVEN_FEDHUB_FEDERATE_GROUP", "Fed group") == "Old Fed (removed)"
    monkeypatch.delenv("RAVEN_FEDHUB_FEDERATE_GROUP")
    assert module._setting("RAVEN_FEDHUB_FEDERATE_GROUP", "Fed group") == "Fed group"


def test_upgrade_retires_the_fed_group_in_the_migration_chain(tmp_path):
    # The real revision chain on a database that predates Users routing: upgrade() itself does
    # the retiring (no Flask app: the setting's default name)
    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    chain = [_migration(n) for n in ("9c4e1d2b7a31_baseline", "4e932cbe1fb6_packages_tak_prereq_to_string",
                                      "b7d3e5a1c2f4_user_source")]
    routes = _migration()
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")

    def seed(conn, name, members):
        conn.execute(sa.text(
            "INSERT INTO groups (name, type, bitpos, created, auto_join, locked) "
            "VALUES (:n, 'SYSTEM', :b, '2026-01-01', 0, 0)"), {"n": name, "b": 10 + len(name)})
        gid = conn.execute(sa.text("SELECT id FROM groups WHERE name = :n"), {"n": name}).scalar()
        for uid, direction in members:
            conn.execute(sa.text(
                "INSERT INTO groups_users (user_id, group_id, direction, enabled) VALUES (:u, :g, :d, 1)"),
                {"u": uid, "g": gid, "d": direction})
        return gid

    try:
        with engine.begin() as conn:
            with Operations.context(MigrationContext.configure(conn)):
                for m in chain:
                    m.upgrade()
            for uid, username in ((1, "Server"), (2, "mixed")):
                conn.execute(sa.text(
                    "INSERT INTO user (id, username, active, fs_uniquifier) VALUES (:i, :u, 1, :f)"),
                    {"i": uid, "u": username, "f": f"f{uid}"})
            fed = seed(conn, "Fed group", [(1, "IN"), (2, "IN"), (2, "OUT")])
            ops = seed(conn, "Ops", [(2, "IN"), (2, "OUT")])
            conn.execute(sa.text("INSERT INTO groups_missions (mission_name, group_id) VALUES ('m', :g)"), {"g": fed})
            conn.execute(sa.text(
                "INSERT INTO data_packages_groups (data_package_id, group_id) VALUES (1, :g)"), {"g": fed})
            with Operations.context(MigrationContext.configure(conn)):
                routes.upgrade()
        with engine.connect() as conn:
            assert conn.execute(sa.text("SELECT name FROM groups ORDER BY name")).scalars().all() == ["Ops"]
            for table in ("groups_users", "groups_missions", "data_packages_groups"):
                assert conn.execute(sa.text(f"SELECT COUNT(*) FROM {table} WHERE group_id = :g"), {"g": fed}).scalar() == 0
            assert conn.execute(sa.text("SELECT COUNT(*) FROM groups_users WHERE group_id = :g"), {"g": ops}).scalar() == 2
    finally:
        engine.dispose()
