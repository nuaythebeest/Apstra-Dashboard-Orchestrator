# Apstra Lab Monitor: workspace UI and System Settings

## What changed

The desktop UI now uses a teal navigation rail and full-page blueprint screens.
Overview remains the multi-POD health dashboard. Select a POD and Blueprint to
open Switches. Existing RZ/VN, CT assignment, Add Port (single/LAG/ESI), interface
state, CSV, Configlet and backup operations remain available.

Navigation groups: Monitoring, Configuration, Advanced, Changes, POD Tools and
Tools. Configlet Presets are POD catalog operations only; Applied Configlets show
blueprint assignments. Backup/Restore continues to use its explicitly entered
SSH target. Narrow screens use a navigation drawer; tables scroll horizontally.

URL state uses hash routes, for example `/#/pods/pod1/blueprints/evpn-vex-virtual/switches`.
The Flask deployment does not need a reverse-proxy catch-all route. Browser
Back/Forward and Reload restore context, including System Settings editors.

Configuration also includes **MicroSegmentation**, a blueprint-scoped Static
VXLAN GBP editor with Tags, directional Matrix, ordered Classification Profiles,
Switch enrollment, and separate Prepare/Policy staging. See
[MICROSEGMENTATION.md](MICROSEGMENTATION.md) for its advisory platform warning and operator
workflow.

## Service templates

System Settings has NTP, SNMP, and DNS tabs. Templates are blueprint-local:

- NTP: server list, optional source IP and routing instance. Hostname delivery
  can resolve on the application server into staged literal IP addresses, or
  preserve the FQDN for target switches that have working DNS.
- SNMPv2c: read-only community and required client IP/prefix allow-list.
- SNMPv3: read-only USM/VACM, SHA authentication and AES128 privacy (authPriv).
- DNS: literal IPv4/IPv6 name-server list, rendered as `system name-server`.
- One Default per service. One Specific template per switch per service.
- Specific replaces the app-managed Default for that service. Removing the
  Specific assignment restores the Default if present.
- Native Apstra settings are not deleted. NTP/DNS ownership collisions are
  blocked; SNMP collisions with the same community/user are blocked. Distinct
  native SNMP identities are preserved, including those needed by Apstra telemetry.

Save persists a draft only. Preview reads actual switches, Configlets and rendered
configuration and shows redacted changes. Apply requires a current Preview token,
rechecks the inputs and stages catalog/blueprint Configlets. It never deploys.
Apply also updates the Default's exclusion condition when a Specific override is
added or removed. Switch details expose the last applied template/source.

Generated Junos configuration uses dedicated `alm_...` configuration groups.
The app owns only Configlets with IDs/names recorded in its encrypted ledger.
Unexpected external edits cause a conflict. A partial Apply retains its recovery
ledger and blocks Commit until reconciled. Refresh and Preview again to retry;
no unrelated blueprint changes are automatically reverted. Catalog objects are
retained when an assignment is removed.

Review & Commit includes **all** staged changes in a Blueprint. Deployment is
rejected unless errors/warnings are zero and every commit-check result is fresh,
successful and belongs to the exact staging version. The UI verifies matching
staging/deployed versions and a zero diff before reporting blueprint deployment.
This is not an end-to-end NTP synchronization or SNMP polling test.

## Storage and API

Set `SYSTEM_SETTINGS_DIR` to choose the local store (default `.system_settings/`).
The store is an encrypted SQLite document store with a local Fernet key. Directory
and file permissions restrict local access. Back up **both** `settings.sqlite3`
and `settings.key`; loss of the key makes the saved templates unreadable.
Do not publish this directory. It is gitignored. It is separate from an Apstra DB
backup and must be included in the application's own backup procedure.

SNMP secrets are redacted in normal UI/API responses. Leave blank on edit to
preserve a stored secret. An explicit, confirmation-gated **Reveal stored SNMP
secrets** action sends the stored secret to the current browser only; use it
only on a trusted screen. Preview, Applied Configlets and diff/review responses
remain redacted. The Preview panel can switch between redacted Configlet JSON
and the rendered Junos `set` configuration. Apstra itself receives the
configuration needed to apply those settings.

The existing optional APP_TOKEN write gate and request auditing are retained.
Credentials for connecting to Apstra remain server-side. Run one app process
(multiple waitress threads are supported); the reconciliation lock is process-local.

New application API routes under `/api/pods/{pod}/blueprints/{bp}`:

| Route | Method | Purpose |
|---|---|---|
| `/system-settings` | GET | Redacted templates, switches, effective assignments/status |
| `/system-settings/templates` | POST | Save draft with optimistic `revision` |
| `/system-settings/templates/{id}` | PUT | Edit draft; omitted/blank secret preserves stored value |
| `/system-settings/templates/{id}/preview` | POST | Read-only preview; optional `remove_assignment: true` |
| `/system-settings/templates/{id}/apply` | POST | Apply using encrypted `token` from Preview; expires after 5 minutes |
| `/review` | GET | Validation, staging status and redacted diff |
| `/commit-check` | POST / GET | Initiate / read Apstra's commit-check |

MicroSegmentation routes share the same blueprint prefix and are documented in
[MICROSEGMENTATION.md](MICROSEGMENTATION.md).

POD-only `/api/pods/{pod}/configlet-presets` supports GET plus `/apply` and
`/remove` POST actions. Existing blueprint-prefixed preset URLs remain compatible.
The existing `/commit` endpoint now enforces validation and commit-check gates.

## Verification

Install Python dependencies with `pip install -r requirements-dev.txt`, then run:

```sh
.venv/bin/python -m pytest tests/unit -q
.venv/bin/python tests/ui/fixture_server.py
```

In a second terminal with Playwright installed:

```sh
node tests/ui/workspace-smoke.cjs
```

The browser test uses local Chrome by default (`PLAYWRIGHT_CHANNEL` can override
the channel). Set `NODE_PATH` if Playwright is installed outside this repository.
Fixture traffic never contacts Apstra. Screenshots go to ignored `test-results/`.

Live integration is an explicit opt-in script:
`tests/live/system_settings_pilot.py`. Supply `APSTRA_LIVE_TEST=1`, `APSTRA_URL`,
`APSTRA_USERNAME`, `APSTRA_PASSWORD`, and `APSTRA_BLUEPRINT` as environment variables.
It requires zero initial staging diff, stages uniquely named test templates,
runs commit-check and removes only its own test Configlets/catalog entries.
It never deploys and never performs a blueprint-wide revert.

`tests/live/microsegmentation_render_pilot.py` is a separate render-only pilot
for the virtual lab. It stages unique Configlets, verifies generated GBP groups,
explicit default discard and validation, then restores the baseline zero diff.
It never deploys and cannot establish real hardware enforcement.

## API / Junos gotchas verified during implementation

- Apstra 6.1.1 rendered output can mix hierarchical Junos, flat set/delete lines
  and `------BEGIN SECTION ...------` markers. The conflict parser handles all
  three, including quoted braces and comments.
- Junos Configlets reject nonempty `negation_template_text`. Keep it empty.
- Condition expressions reject empty membership lists: omit the default exclusion
  clause entirely when there are no Specific switches.
- Catalog Sync and Blueprint Apply are distinct operations. Only System Settings
  reconciles both automatically; legacy presets remain catalog-only.
- Saving drafts, staged graph updates and successful deployment are distinct
  states. A version counter alone is not proof of a device deployment.
- `/errors.version` is the validation-document version, not the staging graph
  version. Validate its freshness against `/meta/errors`; commit-check results
  must instead match the actual `staging_version`.

Junos syntax references: [Configure SNMPv3](https://www.juniper.net/documentation/us/en/software/junos/network-mgmt/topics/topic-map/configure-snmpv3.html),
[SNMP group access privileges](https://www.juniper.net/documentation/us/en/software/junos/network-mgmt/topics/topic-map/access-privileges-for-an-snmp-group.html).

Global templates, Probes and Topology are intentionally outside this release.
Template identifiers and blueprint namespaces are kept separate to support a
future global-template catalog without changing the current assignment model.
