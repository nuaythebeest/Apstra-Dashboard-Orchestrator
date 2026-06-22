# Apstra API — Field-Tested Gotchas (6.1.1, two-stage L3 Clos)

Non-obvious behaviors learned by running against a real fabric, not from docs. Each has bitten a
working integration. Read this BEFORE inventing request bodies or trusting GET-probing.

## Auth & transport
- **Login returns HTTP 201**, not 200. `POST /api/user/login` → body has `token`.
- Auth header is **`AuthToken: <token>`** — NOT `Authorization: Bearer`.
- The API **404s any unknown method+path combo**. `GET /blueprints/{bp}/revert` → 404 even though
  `POST .../revert` exists. **You cannot detect a POST-only route by GET-probing.** Check the bundled
  OpenAPI endpoint TSVs instead (`*-endpoints.tsv`).
- ⚠️ **Never call a destructive route (`/revert`, deletes) "just to check it's registered" — it executes.**

## Null-safety (the #1 source of crashes)
- Apstra returns **`null` for keys that are present** (`type`, `deploy_mode`, `ipv4_subnet`, …).
  `dict.get("key", "fallback")` returns `None` when the key exists with a null value — the fallback
  never applies. Use **`x or default`** everywhere a value is reused as a dict key or sort key.
- Flask `jsonify` sorts keys by default; a `None` dict key raises `TypeError: '<' not supported between
  NoneType and str`. Guard string fields with `or ""` before using as keys.

```python
t = a.get("type") or "other"          # NOT a.get("type", "other")
rows.sort(key=lambda x: x["label"] or "")
```

## Stage → commit model
- All writes **stage** only; nothing hits devices until `PUT /blueprints/{bp}/deploy {version, description}`.
  `version` = `staging_version` from `GET /blueprints/{bp}/diff-status`.
- **Discard staged (GUI "Revert")** = `POST /blueprints/{bp}/revert` with an **EMPTY body**, returns **202**.
  Resets staging to last committed. (`/rollback` is different — Time Voyager revision rollback.)
- **"Has uncommitted changes?" = the `/diff` digest, NOT the version counter.** Apstra increments
  `staging_version` even for staged ops that net to **zero** logical diff (stage-then-revert, idempotent
  PATCH). Sum `digest.node.{added,changed,removed}` + `digest.relationship.{…}`; `0` = nothing to commit.

## Eventual consistency (pervasive)
- After a create POST, the object is **not immediately queryable** via GET (security-zones,
  endpoint-policies, nodes lag a few seconds). Same after deletes.
- Pattern: **seed created ids forward** (don't rely on a fresh GET seeing them); **poll on read-back**
  with a short timeout when one phase depends on another's output.

## Naming / shape
- GUI **"Routing Zone" = API "Security Zone"** (`/security-zones`).
- The **single-object GET and the list GET return different shapes** — don't assume parity. (A VN's
  subnet/gateway showed under different availability in `/virtual-networks/{id}` vs the list dict.)

## Virtual Networks
- **An unbound VN does NOT persist `ipv4_subnet` / `virtual_gateway_ipv4`.** Apstra stores them on the
  *bound instances*. They only stick if `bound_to` is set (leafs + vlan). `virtual_gateway_ipv4_enabled`
  persists regardless. → If a gateway "disappears" after create, the VN is unbound.
- **Binding to a redundancy (MLAG/ESI) pair:** binding only one member → HTTP 422
  `VN_INSTANCES_MISSING_ON_SYSTEMS_IN_REDUNDANCY_GROUP`. Bind BOTH, or bind the **redundancy_group node
  id** as a single `bound_to` entry (covers both members). `bound_to` is an array `[{system_id, vlan_id}]`.
- A VN **auto-creates its Connectivity Template** via body booleans **`create_policy_tagged` /
  `create_policy_untagged`**. No manual CT pipeline needed.
- Field-name trap: the GUI/edit payload uses **`virtual_gateway_ipv4`** (+ `_enabled`), not `ipv4_gateway`.
  Accept both on create.

## Connectivity Templates
- List: `GET /blueprints/{bp}/endpoint-policies` → filter **`visible == true`** (hides internal primitives).
- App-points: `GET /endpoint-policies/{id}/application-points` → nested tree pod→rack→leaf→interface.
  Assigned state is the string **`"used-directly"` / `"used-via-tag"`** (detect `str(state).startswith("used")`),
  unassigned = `"unused"` — it is NOT a boolean.
- Assign/unassign: `PATCH /blueprints/{bp}/obj-policy-batch-apply`
  `{"application_points":[{"id":"<INTERFACE_NODE_ID>","policies":[{"policy":"<ct_id>","used":true}]}]}`.
  **`id` is the interface NODE id, not the if_name.**
- Delete a CT: `DELETE /blueprints/{bp}/endpoint-policies/{id}`. Deleting one still assigned to ports may 422.
  Re-deleting an already-gone CT → 404 (`Endpoint policy with node id … does not exist`) — treat as idempotent.

## Generic systems / server links (`switch-system-links`)
- **Internal** generic system: one POST with
  `new_systems:[{system_type:"server", label, hostname, logical_device:<FULL global LD obj>,
  port_channel_id_min/max:0}]` + `links:[{switch:{system_id, if_name, transformation_id,
  operation_state}, system:{}, new_system_index:0, link_group_label:null, lag_mode:null}]`.
- **External** generic system: 2 steps — (1) `POST external-generic-systems {label, hostname,
  logical_device:<full LD>}` → returns `id`; (2) `POST switch-system-links` with
  `links[].system.system_id=<id>` and NO `new_systems`. If step 2 fails, **roll back** the staged
  external system (`DELETE external-generic-systems/{id}`) to avoid an orphan.
- `operation_state` (`up` / `admin_down`) can be set **inline on the link** — no separate op-state PATCH.

### LAG / ESI (multi-homed)
- **LAG and ESI use the identical body** as single-homed, except every link shares one
  **`link_group_label`** + **`lag_mode`** (`lacp_active` / `lacp_passive` / `static_lag`), with
  `port_channel_id_min/max:0`.
- **LAG** = ≥2 links on the **same leaf**. **ESI** = 1 link on **each leaf of one redundancy pair** —
  **Apstra infers ESI from the topology; no `system_peer` field is required.**
- **Deleting LAG/ESI links:** the aggregate link id `…(label)` is "not a physical link, could not be
  deleted" (422). Delete only the **physical** ids that end with `[n]`:
  `phys = [l for l in link_ids if re.search(r"\[\d+\]$", l)]`.

## Logical devices, ports, transformations
- Add-Port logical devices come from the **GLOBAL** catalog `GET /design/logical-devices`, NOT the
  blueprint LD list (the blueprint only carries LDs already in use).
- **`transformation_id` is NOT guessable from speed.** Example: Juniper_QFX5120-48T returns **`xe-*` for
  BOTH 1G (transformation_id 2) and 10G (transformation_id 1)** on the same physical port. Always read
  Apstra's own `if_name` + `transformation_id` from device-profiles; never hand-generate.
- **Free server-port discovery has no single endpoint.** Compose:
  `experience/web/interface-map-assignments` (node→interface_map) + `…/interface-maps`
  (server/generic-role if_names + device_profile_id) + `…/device-profiles` (transformations→speed)
  − `…/switch-server-links-digest` and `…/cabling-map` (used ports). Key availability by the **physical
  `port_id`** so the same port can't be offered through two transformations.
- Normal port naming 1G→`ge-*`, 10G→`xe-*`, >10G→`et-*` — but see the QFX5120 exception above.

## Field validation quirks
- **Hostname charset:** only `[a-zA-Z0-9]` groups separated by `.` or `-`. **Underscore `_` is rejected**
  (the label may contain `_`, the hostname may not).
- Server-side field validation (hostname, VLAN ranges, etc.) runs **only on the real write**. A no-write
  "dry-run" (proxy GETs, fake writes) validates name→id resolution, topology, port availability, and
  counts — but will NOT catch these field-level rejections.

## Graph queries (`POST /blueprints/{bp}/qe`) — the authoritative source
The cabling-map misses aggregate (`ae*` / port_channel) and loopback interfaces. The interface graph is
authoritative:
```python
# all interfaces on a system (incl. ae*/loopback):
{"query": "node('system',id='<sid>').out('hosted_interfaces').node('interface',name='intf')"}
# link ids for a server's links (for deletion):
{"query": "node('system',id='<sid>').out('hosted_interfaces').node('interface').out('link').node('link',name='lk')"}
# leaf -> redundancy group membership (for ESI validation):
{"query": "node('redundancy_group',name='rg').out('composed_of_systems').node('system',name='s')"}
```

## Resource groups
- New EVPN Routing Zone needs a leaf-loopback pool:
  `PUT /blueprints/{bp}/resource_groups/ip/sz:<sz_id>,leaf_loopback_ips {"pool_ids":[...]}`.
  Assignments **replace** the whole `pool_ids` list — GET the group back to verify.

## Refusing-to-delete defaults
- The default fabric Routing Zone has `sz_type == "l3_fabric"` — guard against deleting it.

## Bulk-import design notes (reusable pattern)
- One endpoint, a `type` column per CSV row, applied in dependency order (RZ → VN → CT → …). Resolve
  human names → ids fresh each phase; seed created ids forward for eventual consistency.
- **Upsert**: existing-by-label → PATCH only the NON-EMPTY cells (blank = leave as-is) so re-importing an
  export never clobbers. New → create.
- Multi-value CSV cells use `;` (commas are the CSV delimiter).
- `#`-prefixed `type` = comment/example row → skip on import (lets exports carry a guide row).
- **Dry-run** = wrap the session so GETs are real but post/put/patch/delete are no-ops returning a fake
  id; run all helpers unchanged, prefix messages with `would:`. Zero staging impact; great safety rail.
