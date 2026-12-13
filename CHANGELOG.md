# Changelog

## Unreleased

### Changed: Federation Hub "Users routing" replaces the "Fed group"

**Every server that updates stops federating until an admin routes users on
Federation Hub > Users routing.** Nothing is routed automatically on upgrade.

- Users routing is now the only way to federate. An admin picks which local users
  go to which partner server; those users' data goes to those partners only, and a
  partner's data reaches only the users routed to it.
- A partner with no routed users shares nothing in either direction: we send it
  nothing, and nothing it sends reaches anyone here.
- Data from a partner Raven can't identify (for example while Federation Hub's admin
  API is down) is dropped rather than delivered.
- The "Fed group" is deleted at startup, with its memberships and its mission and data
  package links. Its former members are no longer federated until they're routed.
  The `RAVEN_FEDHUB_FEDERATE_GROUP` setting is ignored; existing config files still load.
- Partner checks show a partner with no routed users as information ("No users routed
  to this server yet"), not as a warning.
