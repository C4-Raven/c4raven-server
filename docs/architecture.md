# Architecture

How CROW, the free, open-source TAK server by C4 Raven, is put together, for
developers and auditors. The
[README](../README.md) has the overview.

Separate processes run from this same package, each with its own `poetry`
entry point:

| Entry point | What it runs |
| --- | --- |
| `raven` | The main Flask/SocketIO app — the REST API the UI talks to, the web login flow, and everything under `raven/blueprints/`. |
| `eud_handler` | Accepts TCP/SSL connections from ATAK/WinTAK/iTAK devices and other CoT clients. |
| `cot_parser` | Consumes CoT messages off RabbitMQ and persists them (points, routes, alerts, CasEvac, etc.) via the models in `raven/models/`. |
| `fedhub_bridge` | Connects this server to its Federation Hub (optional). |
| `raven_tak_feed` | [TAK Server mode](tak-server-mode.md) only: the CoT feed from TAK Server. |

They all read the same `config.yml` and share the same database via
SQLAlchemy models. Database schema changes go through Alembic migrations in
`raven/migrations/versions/` — the app runs pending migrations itself on
startup, there's no separate manual migration step in normal operation.

Feature areas live under `raven/blueprints/raven_api/` as one file per
concern (`user_api.py`, `group_api.py`, `mission_api.py`, `mediamtx_api.py`,
and so on), each registered into a single aggregate `raven_api` blueprint in
that package's `__init__.py`. Non-web pieces have their own top-level
packages: `eud_handler/`, `cot_parser/`, `mumble/` (optional Mumble server
auth bridge), `maps/`, `plugins/` (ATAK plugin update server), and `forms/`
for WTForms-based validation shared across endpoints.

## Groups and visibility

Whether user A's CoT (position, messages) reaches user B is entirely a
function of shared `GroupUser` rows (`raven/models/GroupUser.py`) — there's
no separate friends/contacts list. Each row has a `direction`: `IN` means
that user's traffic is published into the group, `OUT` means they receive
what's published to it. A's data reaches B whenever some group has A with
`IN` and B with `OUT` — see `route_cot` in `raven/blueprints/raven_api/api.py`
and its equivalent in `raven/cot_parser/cot_parser.py` for where this is
actually applied to routing.

Three kinds of group all feed into that same mechanism:

- **Named groups** (`raven/blueprints/raven_api/group_api.py`'s
  `add_group`/`add_user_to_group`) — what admins manage on the Groups page:
  a real, visible group with its own name, that any number of users can be
  added to with an explicit direction each.
- **Pairwise groups** — auto-created by the "Who Can See Whom" visibility
  diagram in each group's edit modal on the Groups page
  (`get_user_visibility`/`set_user_visibility` in `group_api.py`) when an
  admin connects two specific users without wanting a whole named group for
  just that pair. Named `Link: <userA> and <userB>` (see `PAIRWISE_PREFIX` in
  `raven/group_policy.py`; older servers used `__uv__<userA>__<userB>`), with both directions on both
  users for a mutual ("solid") connection, or one user `IN`-only and the
  other `OUT`-only for a one-way ("dotted") one. These are meant to be
  managed only through the diagram's connect/disconnect actions (each one's
  `description` says as much), but they're ordinary `GroupUser` rows like
  any other — visible and, if truly necessary, editable the same way.
- **`__ANON__`** — the one default every new user gets automatically
  (in `user_api.py`'s `create_user`; there is no self-registration): both
  directions, so new users can see and be seen by each other without an
  admin connecting them first. It's also cot_parser's fallback destination
  for a sender with no `IN` group at all. This only applies going forward —
  accounts created before this existed were never retroactively added, so
  two older accounts can still have zero overlap and be invisible to each
  other until an admin connects them one of the ways above.

Federation Hub visibility is set per user instead, on Federation Hub >
**Users routing** (`raven/fedhub_routing.py`): an admin routes chosen local
users to chosen partner servers, and that is the only way anything is
federated. A routed user's traffic goes to its partners only, and a partner's
data reaches only the users routed to it, through a hidden receive-only route
group per partner (`raven-route-<hash>`). A partner with no routed users
shares nothing in either direction, and anything the bridge can't put down to
a routed partner is dropped. Inbound federated CoT is attributed to the
protected, switched-off `Server` account (`RAVEN_FEDHUB_FEDERATE_USERNAME`),
which is in no group; cot_parser never falls back to its groups or `__ANON__`.
The old "Fed group" (`RAVEN_FEDHUB_FEDERATE_GROUP`, now ignored) is retired
once, on upgrade, by migration `c5f1a7d93e20` (`retire_federate_group`): it's
deleted, unless that would leave a member with no group of their own (their
devices would fall back to `__ANON__`), in which case it's kept, renamed
"Fed group (removed)", as an ordinary group that doesn't federate. See
[Federation Hub integration](#federation-hub-integration) below for the rest
of that pipeline.

## Federation Hub integration

> [!NOTE]
> Federation Hub itself is licensed TAK software and is not bundled. To use
> it, download `takserver-fed-hub_<version>_all.deb` (on Rocky, the `.rpm`; or
> the Docker `.zip`) from [TAK.gov](https://tak.gov) into `~/Downloads` before
> running the installer, which then sets it up for you. See [Federation Hub in
> the setup
> instructions](https://github.com/C4-Raven/c4raven-server-setup/blob/master/docs/install-details.md#federation-hub).
>
> To link CROW to a TAK Server (one that runs its own TAK Federation Hub) step
> by step, see [Connect CROW to a TAK
> Server](https://github.com/C4-Raven/c4raven-server-setup/blob/master/docs/federation-tak-server.md).

`raven/blueprints/raven_api/federation_hub_api.py` proxies Federation Hub's
own admin REST API (connections, broker metrics, CA trust groups,
federations/policy) so the CROW web console's Federation Hub tab
can manage it with just a normal CROW admin login. Federation Hub's native
console requires an mTLS client certificate for every request; this blueprint
holds that certificate on the server side (configured via
`RAVEN_FEDHUB_*` settings in `defaultconfig.py`) and makes the calls on the
logged-in admin's behalf, so browsers never need that certificate imported
just to check on federation status. It also serves that client certificate
itself, 2FA-gated, for the cases that still need the native console directly.

## Development

Dependencies and packaging are managed with [Poetry](https://python-poetry.org/):

```
poetry install
poetry run raven          # start the main app
poetry run eud_handler     # start the EUD/CoT TCP listener, separately
poetry run cot_parser      # start the CoT persistence worker, separately
```

Tests run with `pytest` (configured in `pyproject.toml` to also produce
coverage reports):

```
poetry run pytest
```
