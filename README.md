# Apstra Lab Monitor

A lightweight Flask WebUI for monitoring multiple Juniper Apstra cloud lab PODs simultaneously. Built for teaching labs where an instructor needs a single dashboard view across several student/lab Apstra instances (up to 8 PODs) instead of logging into each one separately.

## Status

The workspace UI now has a Mist-inspired teal sidebar, full-page blueprint screens,
deep links, NTP/SNMP/DNS System Settings templates, and blueprint-scoped Static VXLAN
GBP MicroSegmentation for QFX5120/Junos 24.4+.
Preview and Apply stage changes; Review & Commit enforces validation and commit-check.
See [UI_UPGRADE.md](UI_UPGRADE.md) for current navigation, API, encrypted storage,
test commands and verified gotchas, and [MICROSEGMENTATION.md](MICROSEGMENTATION.md)
for the GBP model, two-phase workflow, API, and safety constraints. The sections below describe the original
dashboard/provisioning implementation; modal-only navigation descriptions are historical.

## What it does

- Polls N Apstra PODs (defined in `pods.yaml`) in parallel and renders a grid of cards, one per POD, color-coded by health (ok / warning / critical / offline / error).
- Each POD card lists its blueprints with a status dot and anomaly badge.
- Clicking a blueprint opens a modal with 5 lazy-loaded tabs pulling live data from that POD's Apstra REST API:
  - **Routing Zones** — security zones (Apstra API calls these "security-zones"; the GUI calls them "Routing Zones"), VRF name, VNI, route-target import/export, VN count per zone.
  - **Virtual Networks** — VN type, VNI, bound security zone, IPv4/IPv6 subnet & gateway, which systems it's bound to.
  - **Anomalies** — full anomaly list with severity, type, affected device, detail string built from the `identity` object, actual vs. expected values; tab badge shows live count.
  - **Configlets** — blueprint-applied configlets, their condition (where they apply), and each generator's `config_style` / `section` / `template_text` / `negation_template_text`, shown in a detail drawer.
  - **Switches** — all system nodes (spine/leaf/access), deploy mode, operational/agent connection status, management IP, platform.
- A slide-in detail drawer (shared across tabs) shows full record detail when a row is clicked.
- Auto-refresh strip at the top with a progress bar and manual refresh button.

## Project layout

```
apstra-lab-monitor/
├── app.py             Flask backend — all REST routes, Apstra session handling
├── pods.yaml           POD inventory + credentials (NOT committed to git — see note below)
├── requirements.txt    Python deps
├── run.sh               One-line start script (installs deps, sets PORT=8080, runs app.py)
└── templates/
    └── index.html       Single-file frontend: HTML + CSS (light theme) + vanilla JS
```

## How to run

```bash
cd "apstra-lab-monitor"
bash run.sh
```

This installs `requirements.txt` via pip and starts Flask on port 8080 (port 5000 is avoided because macOS AirPlay Receiver occupies it by default). Open **http://localhost:8080**.

Manual equivalent:
```bash
pip3 install -r requirements.txt
PORT=8080 python3 app.py
```

On startup the app eagerly logs into every POD in parallel (`init_sessions()`) and prints how many connected successfully before the Flask server starts serving.

## Run with Docker

No `pods.yaml` is required for the container: start with an empty inventory and
add Apstra clusters from the UI. Docker Engine with the Compose plugin is the
only prerequisite.

```bash
cp .env.example .env
# Edit .env: replace APP_TOKEN with `openssl rand -hex 32` output.
docker compose up --build -d
docker compose logs -f dashboard
```

Open `http://localhost:8080`, then select **Add Apstra Cluster**. The Compose
service runs as a non-root user, exposes only port 8080, and uses
`APSTRA_VERIFY=true` by default. Set it to `false` only for a trusted lab that
uses a self-signed Apstra certificate.

The named volume `apstra_dashboard_data` retains UI-added clusters, the
encryption keys needed to read them, System Settings/MicroSegmentation state,
backup schedules, backups, and audit logs across container recreation. Do not
run `docker compose down -v` unless intentionally deleting all of that local
state. To stop the service while preserving data:

```bash
docker compose down
```

For an optional YAML bootstrap inventory, create `pods.yaml` from the example
and start with the override below. Runtime UI cluster management remains the
preferred path and does not require YAML.

```bash
cp pods.yaml.example pods.yaml
# Edit pods.yaml with your bootstrap clusters.
docker compose -f compose.yaml -f compose.bootstrap.yaml up --build -d
```

## Add an Apstra Cluster from the UI

Use **Add Apstra Cluster** in the header, then enter the Apstra URL, username,
and password. The app normalizes an optional `/api` suffix, logs in through
`POST /api/user/login`, and performs a read-only Blueprint discovery before it
saves anything. A failed login/discovery leaves the inventory unchanged; adding
a cluster never stages or deploys configuration to Apstra.

Runtime-added clusters are saved across restarts in `.pod_registry/` rather
than in `pods.yaml`. Its SQLite documents are encrypted with a local Fernet key
and both the database and key use owner-only filesystem permissions. Keep the
directory (database **and** key) with any host-level backup; it is ignored by
Git. The UI/API never returns the username, password, or session token.

Open **Add Apstra Cluster** again to see every saved runtime cluster. **Remove**
deletes the selected encrypted credential record and immediately removes it
from the dashboard/session pool. It is deliberately limited to UI-added
clusters; YAML bootstrap entries are read-only in the UI. Neither operation
changes the target Apstra cluster.

`pods.yaml` remains supported as an optional bootstrap inventory for existing
lab clusters.

## Configuration — `pods.yaml`

Each POD entry supports two auth modes (use one):

```yaml
pods:
  - id: pod1
    name: "DC-Site1"
    host: "https://apstra-xxxx.aws.apstra.com/"
    username: "admin"
    password: "yourpassword"      # Option A: username/password (auto re-login on token expiry)

  - id: pod2
    name: "DC-OnPrem"
    host: "https://172.16.1.5/"
    token: "eyJhbGci..."          # Option B: pre-supplied token (no password stored, but does NOT auto-refresh)
```

- `id` must be unique — used in API URLs (`/api/pods/<pod_id>/...`).
- `host` accepts either a full URL or a bare IP/hostname (the backend prefixes `https://` and appends `/api` automatically).
- Token mode: if the token expires, the app surfaces `"Token expired or invalid — update token in pods.yaml"` and marks the POD offline rather than crashing.
- Username/password mode: session re-logs in automatically on a 401.

The app and `MAX_WORKERS=8` in `app.py` support up to 8 concurrent POD
summaries. You can add bootstrap entries in YAML or add clusters at runtime
through the UI.

**Security note:** `pods.yaml` currently stores plaintext passwords for lab/teaching credentials. This is acceptable for an isolated teaching environment but should not be committed to a shared/public repo as-is. Consider `.gitignore`-ing it and shipping a `pods.yaml.example` instead before pushing anywhere public.

## Backend (`app.py`) — key implementation notes

- **`ApstraSession`** class wraps one `requests.Session` per POD, thread-safe via a per-session `Lock`. Apstra login returns **HTTP 201** (not 200) with a JSON body containing `token`, sent on subsequent calls as the `AuthToken` header.
- **Session pool** (`_sessions` dict, keyed by `pod_id`) is built lazily via `get_session()`, but `init_sessions()` warms it for all PODs in parallel at startup using `ThreadPoolExecutor`.
- **`fetch_pod_summary()`** builds the per-POD card data: iterates blueprints, fetches anomalies and system nodes per blueprint, and rolls up totals + overall status (`ok`/`warning`/`critical`/`offline`/`error`).
- **`/api/pods`** runs `fetch_pod_summary` for every POD concurrently (`ThreadPoolExecutor(max_workers=8)`) and assembles results in original order.
- **Null-safety pattern (important, hard-won fix):** Flask 3.x's `jsonify` serializes with `sort_keys=True` by default. Apstra's API often returns `null` for fields like `type` or `deploy_mode`. `dict.get("key", "fallback")` only applies the fallback when the *key is missing* — if the key exists with value `None`, `.get()` still returns `None`. That produced `None` as a dict key (e.g. `by_type[None] += 1`), and sorting a dict with mixed `None`/`str` keys raises `TypeError: '<' not supported between instances of 'NoneType' and 'str'`. Fix applied everywhere this pattern could occur:
  ```python
  t = a.get("type") or "other"          # NOT a.get("type", "other")
  m = node.get("deploy_mode") or "unknown"
  ```
  And every `.sort(key=lambda x: ...)` call guards string fields with `or ""`, e.g. `x["label"] or ""`. If you add new fields pulled from the Apstra API, assume any of them can be `null` and apply this same `or` pattern before using the value as a dict key or sort key.
- Routes are all under `/api/pods/<pod_id>/blueprints/<blueprint_id>/...` plus the top-level `/api/pods`. Each route calls `get_session(pod_id)` then one or more `s.get(path)` calls against the Apstra REST API, reshapes the JSON into a flat list of dicts the frontend expects, and returns `jsonify(...)`. Errors are caught per-route and returned as `{"error": str(e)}, 500` rather than crashing the whole app.
- Apstra naming gotcha to remember: the GUI's "**Routing Zone**" = the API's "**Security Zone**" (`/security-zones` endpoint). The code and frontend labels use "Routing Zone" for the user-facing label but call the `/security-zones` endpoint internally.

## Frontend (`templates/index.html`) — key implementation notes

Single file: Bootstrap 5 + Font Awesome (via CDN) + vanilla JS, no build step.

- **Theme:** Light theme implemented entirely through CSS custom properties on `:root` (`--bg`, `--panel`, `--card`, `--border`, `--blue2`, `--green`, `--yellow`, `--red`, `--purple`, `--muted`, `--text`, `--surface`, `--surface2`). The project went dark → light; if you need to support both, the cleanest path is a `data-theme` attribute on `<html>` with two variable blocks, plus a toggle button — currently there is only one theme (light) hardcoded into `:root`.
- **Tabs:** 5 tabs — `rz`, `vn`, `anom`, `cfg`, `sw` — managed via a `tabLoaded = {}` state object reset on modal open (`openModal()`), so each tab's data is fetched from its API endpoint only the first time it's clicked (lazy loading), not on every modal open.
- **`switchTab(tab, skipLoad)`** toggles `.active` class on tab buttons/panes and triggers `loadTab(tab)` unless already loaded.
- **`loadTab(tab)`** maps tab key → endpoint:
  ```js
  const endpoints = {
    rz:   `/api/pods/${currentPodId}/blueprints/${currentBpId}/routing-zones`,
    vn:   `/api/pods/${currentPodId}/blueprints/${currentBpId}/virtual-networks`,
    anom: `/api/pods/${currentPodId}/blueprints/${currentBpId}/anomalies`,
    cfg:  `/api/pods/${currentPodId}/blueprints/${currentBpId}/configlets`,
    sw:   `/api/pods/${currentPodId}/blueprints/${currentBpId}/switches`,
  };
  ```
- **Detail drawer** (`.detail-drawer`) slides in from the right over the active tab pane (`transform:translateX(100%)` → `translateX(0)`) and is reused by all tabs; each tab has its own `show*Detail()` function that populates it (e.g. `showCfgDetail(cfg)` for Configlets, rendering generator `template_text` / `negation_template_text` in `<pre>` blocks).
- **Note:** code comments and the `tabLoaded` doc-comment near line 389 still mention a `ct` (Connectivity Templates) key — that feature was explored (batch → pipeline → type-specific policy structure) and then fully removed per requirements; the stray comment is stale and can be cleaned up.

## Known gaps / good next steps in Claude Code

- No persistent storage — every modal open re-fetches from Apstra (acceptable for a teaching dashboard, but consider light caching if PODs are slow to respond).
- No auth/access control on the Flask app itself — anyone who can reach port 8080 can see all PODs' data and the plaintext-adjacent `pods.yaml` is loaded into memory.
- `pods.yaml` should be split into a `.gitignore`'d real config and a checked-in `pods.yaml.example`.
- No automated tests (unit tests for the null-safety helpers and route shaping logic would be valuable given how many `TypeError`s came from `None` handling).
- Auto-refresh interval/strip exists in the UI but verify its polling interval and whether it re-fetches open modal tabs or only the POD grid.
- Consider extracting the Apstra REST calls into a small client module (separate from Flask routes) if this grows — would also make it easier to reuse for a CLI or different frontend later.

## Reference

- Juniper Apstra REST API: login endpoint returns **HTTP 201**, not 200, on success.
- Auth header: `AuthToken: <token>` (not `Authorization: Bearer`).
- Apstra skill available in this Claude session (`anthropic-skills:apstra-api`) covers REST API/Python SDK patterns, blueprints, graph queries, and resource pools if you need a refresher while continuing this in Claude Code.
