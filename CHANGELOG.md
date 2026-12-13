# Changelog

## 2.5.28 (13 December 2026)

### Added: Network tab for admins

- A new admin tab, **Network**, shows a live map of every local device heard in the last
  24 hours, grouped by the radio network it connects through, or under "Internet &
  cellular" for everything else.
- Each device shows its health (live, stale or lost), whether it's a gateway, and which
  devices a gateway relays. The EUDs page also shows when a device is connected over a
  radio.
- Admins can ping a radio two ways: a TAK ping (through its connection) and an ICMP ping
  (to its address). Ping is offered for radios only, not internet or cellular devices.
  "Ping all" pings every radio in a network at once.
- Admins can disconnect a device from the tab.
- Radio networks are the address ranges your IP radios hand out. Add, change and remove
  them in the tab's range editor, which checks a range as you type.
- Read-only admins can view the tab when given the "Network" area; addresses (IPs and
  ranges) are hidden from them and they can't ping, disconnect or edit.
- An optional Federation switch shows the partner servers and the users routed to each,
  plus devices heard from partners.
- The database migration adds the radio networks table and a few device columns. It is
  safe to run over a database that already has some of them.

### Fixed

- Sending a file to a user from the web UI failed with a server error: the
  code imported a web page handler that shares the data-package module's name.
- The Network tab showed partner servers by ID instead of by name, for the
  same reason.

## 2.5.27 (13 December 2026)

### Changed: Federation Hub "Users routing" replaces the "Fed group"

**Every server that updates stops federating until an admin routes users on
Federation Hub > Users routing.** Nothing is routed automatically on upgrade.

- Users routing is now the only way to federate. An admin picks which local users
  go to which partner server; those users' data goes to those partners only, and a
  partner's data reaches only the users routed to it.
- A partner with no routed users shares nothing in either direction: we send it
  nothing, and nothing it sends reaches anyone here.
- The hub's share rule for every partner without routed users always blocks routed
  users' data, even when nobody is routed anywhere, and a partner whose last routed
  user is removed (or deleted) is never opened back up to "Everything". Events the
  bridge already tagged for a route just removed reach no partner.
- Data from a partner Raven can't identify (for example while Federation Hub's admin
  API is down) is dropped rather than delivered.
- The "Fed group" is deleted once, on upgrade (by the database migration), with its
  memberships and its mission and data package links. Its former members are no longer
  federated until they're routed. A group named "Fed group" created afterwards is an
  ordinary group and stays. The `RAVEN_FEDHUB_FEDERATE_GROUP` setting is ignored;
  existing config files still load.
- If the "Fed group" was some members' only group, it isn't deleted: it's renamed
  "Fed group (removed)" and kept as an ordinary group that no longer federates, so
  those users' devices don't fall back to sending to and reading `__ANON__` (anonymous
  and plain TCP clients). Their usernames are logged and recorded in the Security
  Audit trail ("federate_group_kept"); move them to other groups, then delete it.
- Partner checks show a partner with no routed users as information ("No users routed
  to this server yet"), not as a warning.
