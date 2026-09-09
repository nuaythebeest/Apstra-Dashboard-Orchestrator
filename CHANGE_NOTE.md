# 2026-09-07 — Workspace UI and System Settings

- Mist-inspired teal sidebar; full-page Switches, Networks, Configlets and change
  review. Hash URLs preserve POD/Blueprint and support browser navigation.
- NTP and SNMPv2c/v3 templates, blueprint defaults and specific-switch overrides,
  encrypted draft storage, redacted previews and automatic Configlet assignment.
- Apply stages only; Commit is gated by clean validation and fresh device
  commit-check results for the exact staging version.
- Preserved existing provisioning, LAG/ESI, CT, CSV, backup and catalog-only
  Configlet preset functions. Retained the user's existing optional APP_TOKEN
  behavior and aligned its stale test expectation.
- Added unit/API tests, an isolated browser fixture and an opt-in stage-only
  integration runner. Details: [UI_UPGRADE.md](UI_UPGRADE.md).

## Verified

- Browser: desktop/mobile navigation, deep links, template editor, redacted
  preview, staging, assignment removal, context switching and effective settings.
- Live Apstra 6.1.1: `evpn-vex-virtual`, five vEX switches. NTP Default,
  SNMPv2c Default and SNMPv3 Specific Override all staged/read back successfully;
  repeat Apply did not duplicate Configlets. Commit-check succeeded on all five.
- Removed the test override and restored Default assignment. Removed only the
  uniquely named test Configlets/catalog entries; final staged diff was zero.
- No device deployment, real SNMP polling, or NTP synchronization is claimed.

Existing dirty working-tree changes were preserved. Credentials are not stored
in this change note or committed project files.

# 2026-09-08 — MicroSegmentation

- Added blueprint-scoped Static VXLAN GBP Tags, directional default-deny Matrix,
  ordered Classification Profiles, and opt-in Switch assignment.
- Added advisory QFX5120/Junos 24.4+ warnings, complete ESI group checks, unmanaged-config and
  external-drift conflicts, encrypted ownership state, idempotent staging, and
  partial-Apply commit blocking.
- Separated hardware Prepare from Policy deployment. Hardware preparation stays
  in place after policy unenrollment; Matrix/Profile edits do not trigger it again.
- Added desktop/mobile UI, JSON import/export (assignments cleared on import),
  rendered evidence/status, and explicit counter-unavailable reporting.
- Unit/API suite, browser click-through, and the virtual-lab render-only pilot
  passed. The pilot rendered three GBP groups including explicit default discard,
  reported 0 validation errors/warnings, cleaned back to zero diff, and did not
  deploy. Real QFX5120 enforcement and live counters remain unverified.

Platform/firmware detection is warning-only: unsupported or unknown devices can
still Preview and stage Configlets for lab/render validation.

Implementation details: [MICROSEGMENTATION.md](MICROSEGMENTATION.md).
