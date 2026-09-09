# MicroSegmentation (Static VXLAN GBP)

## Scope and safety model

MicroSegmentation is a blueprint-scoped intent editor intended for Juniper
QFX5120 on Junos OS 24.4R1 or later. It creates Apstra catalog Configlets and Blueprint
assignments through the REST API. **Apply stages only**; deployment remains in
Review & Commit and is protected by validation plus a fresh device commit-check.
Platform and firmware checks are advisory warnings: they do not block Preview,
Configlet creation, or staging on a virtual/unknown platform. Junos commit-check
and deployment can still fail when the target does not support the generated CLI.

The feature is opt-in per Switch. A Blueprint has one directional Tag matrix and
one enforcement mode (Egress by default, Ingress optional). A Classification
Profile can be assigned to many Switches, but each Switch can use only one
Profile. A numeric GBP Tag has one meaning throughout the Blueprint.

Prepare Switches is deliberately separate from Policy Apply because enabling
the GBP forwarding profile can restart the PFE. Preparation is sticky: removing
a Switch from policy removes only app-owned classification/policy assignment;
it does not remove the hardware profile. Changing only Tags, rules, or Matrix
does not require Prepare again. Adding a Switch or changing enforcement mode
does.

## Supported v1 classification

- IPv4 and IPv6 prefix
- MAC address
- VLAN ID
- Interface
- Interface + VLAN only when the Profile explicitly selects Service Provider
  encapsulation style

TCP/UDP source/destination ports and RADIUS assignment are not supported in v1.
Unmatched classification receives no fallback Tag. MAC and IP rules may assign
different Tags. The app permits this because a profile does not establish that a
MAC and an IP belong to the same endpoint; Policy Preview issues an advisory
instead. Avoid letting one endpoint match conflicting MAC and IP rules because
Junos documents that result as indeterminate on QFX5120. IP filters use
`no-longest-prefix-match`; category priority still applies between IP, MAC,
VLAN, and interface classifiers. A Profile can contain IPv4, IPv6, MAC, VLAN,
and interface rules; the rules independently assign a Tag rather than forming a
compound AND match (except interface + VLAN).

## Generated Junos names

Profile names are normalized to an uppercase Junos-safe base and appear in the
rendered classification filter names. For example, Profile `GBP-TAG` produces
`GBP-TAG-IPV4`, `GBP-TAG-IPV6`, and `GBP-TAG-L2`. The Policy Matrix has an
editable policy filter name, defaulting to `GBP-POLICY`. With that default,
per-pair counters are named `GBP-10-20` and the final counter is
`GBP-DEFAULT-DENY`.

The `alm_mseg_*` configuration groups and Apstra Configlet labels remain
internal ownership handles. They make update, drift detection, and rollback
idempotent; they are not the names of the Junos firewall filters or counters.

## Policy behavior

Every source/destination Tag pair compiles to an explicit directional term. A
missing Matrix cell is Deny, including same-Tag traffic. Each term has a named
counter and the policy ends with an unconditional counter plus discard:

```text
set firewall family any filter GBP-POLICY term T-10-20 from gbp-src-tag 10
set firewall family any filter GBP-POLICY term T-10-20 from gbp-dst-tag 20
set firewall family any filter GBP-POLICY term T-10-20 then count GBP-10-20
set firewall family any filter GBP-POLICY term T-10-20 then accept
set firewall family any filter GBP-POLICY term DEFAULT-DENY then count GBP-DEFAULT-DENY
set firewall family any filter GBP-POLICY term DEFAULT-DENY then discard
```

Junos excludes some broadcast, multicast, unknown-unicast, and switch-originated
traffic from GBP enforcement. The UI warns about this and never presents a
rendered configuration as proof that every packet class is enforced.

## Operator workflow

1. Create the GBP Tag registry and directional Matrix.
2. Create ordered Classification Profiles.
3. Enroll Switches and assign exactly one Profile to each. Review the compatibility
   warning when a Switch is not verified as QFX5120/Junos 24.4+.
4. Save Draft, Preview Prepare, inspect conflicts, and Apply preparation.
5. Review & Commit preparation; verify the Switch returns ready.
6. Preview Policy, Apply policy staging, then Review & Commit again.
7. Use Switches & Status for Draft/Needs preparation/Prepared/Staged/Deployed,
   drift, and recovery state.

ESI/redundancy-group members must be selected as a complete set and use the same
Profile. Existing unmanaged GBP configuration or an externally changed managed
Configlet blocks Apply. Partial Apply records its progress, blocks Commit, and is
recovered by Refresh → Preview → Apply or **Undo incomplete Apply**. Undo touches
only the Configlets recorded for that partial operation; no automatic
Blueprint-wide revert runs.

JSON export uses schema version 1. Import clears all Switch assignments so an
intent cannot silently enroll devices in another Blueprint.

## Application API

All paths start with `/api/pods/{pod}/blueprints/{blueprint}`:

| Route | Method | Purpose |
|---|---|---|
| `/microsegmentation` | GET | Draft, Switch capability/status, drift, operation history |
| `/microsegmentation/draft` | PUT | Validate and save with optimistic `revision` |
| `/microsegmentation/preview` | POST | Read-only Prepare or Policy plan and 5-minute token |
| `/microsegmentation/apply` | POST | Revalidate token/controller state and stage Configlets |
| `/microsegmentation/undo` | POST | Undo only the latest incomplete Apply; never Blueprint-wide revert |
| `/microsegmentation/export` | GET | Portable schema-v1 intent |
| `/microsegmentation/import` | POST | Import Draft with assignments cleared |

Generated Configlets use `config_style: junos`,
`section: set_based_system`, and `ref_archs: ["two_stage_l3clos"]`. Dedicated
`alm_mseg_*` groups and a local encrypted ownership ledger make reconciliation
idempotent and allow conflict/drift detection. Catalog objects are retained when
Blueprint assignments are removed.

## Verification

```sh
.venv/bin/python -m pytest -q
.venv/bin/python tests/ui/fixture_server.py
NODE_PATH=/path/to/playwright/node_modules node tests/ui/workspace-smoke.cjs
```

The opt-in live pilot is render-only and refuses a non-zero initial diff:

```sh
APSTRA_LIVE_TEST=1 APSTRA_BLUEPRINT=evpn-vex-virtual \
  .venv/bin/python tests/live/microsegmentation_render_pilot.py
```

It runs the compiler directly for a virtual lab, stages uniquely named Configlets,
verifies the generated groups and explicit
default discard in rendered config, and removes only those objects. It never
deploys and does not claim real enforcement or counter telemetry.

## Juniper references

- [GBP Processing](https://www.juniper.net/documentation/us/en/software/junos/evpn/topics/topic-map/evpn-vxlan-gbp-processing.html)
- [GBP Profiles](https://www.juniper.net/documentation/us/en/software/junos/evpn/topics/concept/evpn-vxlan-gbp-profiles.html)
- [Firewall filter statement for QFX](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/filter-edit-firewall-qfx-series.html)
- [Micro-Segmentation in DC with Apstra and Junos](https://community.juniper.net/blogs/adam-jarvis/2024/08/13/micro-segmentation-in-dc-with-apstra-and-junos)
