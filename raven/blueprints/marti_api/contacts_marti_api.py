"""TAK contact list."""

from flask import Blueprint, jsonify
from sqlalchemy import select

from raven import federation_visibility
from raven.extensions import db
from raven.marti_auth import marti_caller_required
from raven.models.EUD import EUD

contacts_api = Blueprint("contacts_api", __name__)


@contacts_api.route("/Marti/api/contacts/all", methods=["GET"])
@marti_caller_required
def get_all_contacts():
    contacts = []
    visibility = federation_visibility.for_request()
    for eud in db.session.execute(visibility.apply(select(EUD), visibility.eud_clause())).scalars():
        contacts.append(
            {
                "filterGroups": [],
                "notes": eud.user.username if eud.user else "",
                "callsign": eud.callsign,
                "team": eud.team.name if eud.team else "Cyan",
                "role": eud.team_role or "Team Member",
                "takv": f"{eud.platform} {eud.version}",
                "uid": eud.uid,
            }
        )
    return jsonify(contacts)
