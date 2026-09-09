"""Blueprint-local service intent, encrypted storage and Configlet reconciliation.

Save never contacts Apstra. Preview is read-only. Apply reconciles only this
application's Configlets; deployment remains a separate, checked operation.
"""
import copy
import hashlib
import ipaddress
import json
import os
import re
import shlex
import socket
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import quote

from cryptography.fernet import Fernet
from flask import Blueprint, jsonify, request

SECRET_FIELDS = {"community", "auth_password", "privacy_password"}
ROLES = {"leaf", "spine", "superspine", "access"}
SERVICES = ("ntp", "snmp", "dns")


class SettingsError(ValueError):
    pass


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def path_id(value):
    return quote(str(value), safe="")


def redact_config(value):
    """Redact CLI secrets even in nested diff/API results, not just form fields."""
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if k.lower() in SECRET_FIELDS else redact_config(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_config(v) for v in value]
    if not isinstance(value, str):
        return value
    atom = r'(?:"(?:[^"\\]|\\.)*"|[^\s;{}]+)'
    value = re.sub(r'\b(community|authentication-password|privacy-password|authentication-key|privacy-key)\s+' + atom,
                   lambda m: m.group(1) + ' "[REDACTED]"', value)
    return value


def public_template(item):
    out = copy.deepcopy(item)
    for key in SECRET_FIELDS:
        if key in out.get("values", {}):
            out["values"][key + "_set"] = bool(out["values"].pop(key))
    return out


def word(value, name, secret=False):
    value = str(value or "").strip()
    # Reject CLI/Jinja delimiters rather than relying on quoting executable text.
    if not value or len(value) > 255 or re.search(r'[\x00-\x1f\x7f{};"\\]', value):
        raise SettingsError("Invalid " + name)
    if not secret and not re.fullmatch(r'[A-Za-z0-9_.:@/+-]+', value):
        raise SettingsError("Invalid " + name)
    return value


def normalize(body, previous=None):
    previous = previous or {}
    service = body.get("service", previous.get("service"))
    if service not in SERVICES or (previous and previous["service"] != service):
        raise SettingsError("Service must be ntp, snmp, or dns and cannot change")
    name = str(body.get("name", "")).strip()
    if not name or len(name) > 80:
        raise SettingsError("Template name is required (maximum 80 characters)")
    scope = body.get("scope", "none")
    if scope not in {"none", "default", "specific"}:
        raise SettingsError("Invalid assignment scope")
    ids = body.get("switch_ids", [])
    if not isinstance(ids, list) or not all(isinstance(i, str) and i for i in ids):
        raise SettingsError("switch_ids must be a list of node IDs")
    ids = sorted(set(ids)) if scope == "specific" else []
    if scope == "specific" and not ids:
        raise SettingsError("Choose at least one switch")
    values = body.get("values") or {}
    if not isinstance(values, dict):
        raise SettingsError("Invalid settings document")
    if service == "ntp":
        servers = values.get("servers", [])
        if not isinstance(servers, list) or not 1 <= len(servers) <= 8:
            raise SettingsError("Provide 1–8 NTP servers")
        hostname_mode = values.get("hostname_mode", "resolve")
        if hostname_mode not in {"resolve", "fqdn"}:
            raise SettingsError("NTP hostname delivery must be resolve or fqdn")
        clean = {"servers": list(dict.fromkeys(word(s, "NTP server") for s in servers)),
                 "hostname_mode": hostname_mode}
        for key in ("source_address", "routing_instance"):
            if values.get(key):
                clean[key] = word(values[key], key)
        if clean.get("source_address"):
            try:
                ipaddress.ip_address(clean["source_address"])
            except ValueError:
                raise SettingsError("NTP source address must be an IP address")
    elif service == "dns":
        servers = values.get("servers", [])
        if not isinstance(servers, list) or not 1 <= len(servers) <= 8:
            raise SettingsError("Provide 1–8 DNS servers")
        try:
            clean = {"servers": list(dict.fromkeys(str(ipaddress.ip_address(server)) for server in servers))}
        except ValueError:
            raise SettingsError("DNS servers must be IP addresses")
    else:
        version = values.get("version", "v3")
        if version not in {"v2c", "v3"}:
            raise SettingsError("Choose SNMPv2c or SNMPv3")
        clean = {"version": version}
        def secret(key):
            raw = values.get(key) or previous.get("values", {}).get(key)
            raw = word(raw, key, secret=True)
            if key != "community" and not 8 <= len(raw) <= 64:
                raise SettingsError("SNMPv3 passwords must contain 8–64 characters")
            return raw
        if version == "v2c":
            clean["community"] = secret("community")
            clients = values.get("clients", [])
            if not isinstance(clients, list) or not clients:
                raise SettingsError("Provide at least one allowed SNMP client IP/prefix")
            try:
                clean["clients"] = sorted(set(str(ipaddress.ip_network(c, strict=False)) for c in clients))
            except ValueError:
                raise SettingsError("Invalid SNMP client IP/prefix")
        else:
            clean.update(username=word(values.get("username"), "SNMP username"),
                         auth_password=secret("auth_password"), privacy_password=secret("privacy_password"))
    return {"id": previous.get("id") or uuid.uuid4().hex, "name": name, "service": service,
            "scope": scope, "switch_ids": ids, "values": clean,
            "revision": previous.get("revision", 0) + 1}


def validate_assignments(templates):
    for service in SERVICES:
        selected = [t for t in templates if t["service"] == service]
        if sum(t["scope"] == "default" for t in selected) > 1:
            raise SettingsError("Only one Blueprint Default is allowed per service")
        seen = set()
        for item in selected:
            if item["scope"] == "specific":
                if seen.intersection(item["switch_ids"]):
                    raise SettingsError("A switch can have only one Specific template per service")
                seen.update(item["switch_ids"])


def effective(templates, switches):
    validate_assignments(templates)
    result = {}
    for switch in switches:
        result[switch["id"]] = {}
        for service in SERVICES:
            candidates = [t for t in templates if t["service"] == service]
            specific = next((t for t in candidates if t["scope"] == "specific" and switch["id"] in t["switch_ids"]), None)
            chosen = specific or next((t for t in candidates if t["scope"] == "default"), None)
            if chosen:
                result[switch["id"]][service] = {"id": chosen["id"], "name": chosen["name"],
                                                   "source": "Override" if specific else "Default"}
    return result


def ntp_addresses(server):
    """Return literal IPs so device commit-check does not depend on leaf DNS."""
    try:
        return [str(ipaddress.ip_address(server))]
    except ValueError:
        pass
    try:
        records = socket.getaddrinfo(server, 123, type=socket.SOCK_DGRAM)
    except socket.gaierror:
        raise SettingsError("Unable to resolve NTP hostname from the application server: " + server)
    addresses = []
    for record in records:
        address = record[4][0]
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError:
            continue
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise SettingsError("NTP hostname returned no IP addresses: " + server)
    return addresses


def render(item, group):
    v = item["values"]
    if item["service"] == "ntp":
        servers = [address for server in v["servers"] for address in
                   (ntp_addresses(server) if v.get("hostname_mode", "resolve") == "resolve" else [server])]
        lines = ["system ntp server " + server +
                 (" routing-instance " + v["routing_instance"] if v.get("routing_instance") else "")
                 for server in servers]
        if v.get("source_address"):
            lines.append("system ntp source-address " + v["source_address"])
    elif item["service"] == "dns":
        lines = ["system name-server " + server for server in v["servers"]]
    elif v["version"] == "v2c":
        q = lambda s: '"' + s + '"'
        prefix = "snmp community " + q(v["community"])
        lines = [prefix + " authorization read-only"] + [prefix + " clients " + c for c in v["clients"]]
    else:
        q = lambda s: '"' + s + '"'
        user = q(v["username"])
        lines = [
            f'snmp view {group} oid .1 include',
            f'snmp v3 usm local-engine user {user} authentication-sha authentication-password {q(v["auth_password"])}',
            f'snmp v3 usm local-engine user {user} privacy-aes128 privacy-password {q(v["privacy_password"])}',
            f'snmp v3 vacm security-to-group security-model usm security-name {user} group {group}',
            f'snmp v3 vacm access group {group} default-context-prefix security-model usm security-level privacy read-view {group}',
        ]
    # The group owns only generated service configuration. Never delete system
    # NTP/SNMP/DNS globally: Apstra may rely on native telemetry and DNS settings.
    text = "\n".join([f"delete groups {group}"] + [f"set groups {group} " + line for line in lines] + [f"set apply-groups {group}"])
    # Apstra Junos rendering handles removed Configlets when assembling the
    # replacement configuration. The API rejects nonempty negation for Junos.
    return text, ""


def config_paths(config):
    """Normalize flat or hierarchical Junos into token paths for conflict checks."""
    if not isinstance(config, str):
        raise SettingsError("Rendered configuration unavailable")
    # Apstra joins hierarchical generator output and set_based_system commands.
    # Extract only top-level command lines; leave indented policy/script text alone.
    flat, hierarchy = [], []
    for line in config.splitlines():
        if re.fullmatch(r'\s*-+(?:BEGIN|END) SECTION .*?-+\s*', line):
            continue
        if line.startswith(("set ", "delete ")) and not line.rstrip().endswith(';'):
            if line.startswith("set "):
                flat.append(shlex.split(line)[1:])
        else:
            hierarchy.append(line)
    lexer = re.findall(r'"(?:\\.|[^"\\])*"|/\*.*?\*/|\#[^\n]*|[{};]|[^\s{};]+', '\n'.join(hierarchy), re.S)
    stack, pending, paths = [], [], flat
    for token in lexer:
        if token.startswith(('#', '/*')):
            continue
        if token in {"replace:", "inactive:", "delete:"}:
            continue
        if token in {"{", "}", ";"}:
            for c in token:
                if c == "{":
                    stack.append(pending); pending = []
                elif c == ";":
                    paths.append(sum(stack, []) + pending); pending = []
                else:
                    if not stack:
                        raise SettingsError("Cannot parse rendered Junos configuration")
                    stack.pop(); pending = []
        else:
            pending.append(shlex.split(token)[0] if token.startswith('"') else token)
    if stack or pending:
        raise SettingsError("Cannot parse rendered Junos configuration")
    return paths


def service_conflict(paths, item, owned_groups):
    for parts in paths:
        if parts[:1] == ["groups"]:
            if len(parts) > 1 and parts[1] in owned_groups:
                continue
            parts = parts[2:]
        if item["service"] == "ntp" and parts[:2] == ["system", "ntp"]:
            return True
        if item["service"] == "dns" and parts[:2] == ["system", "name-server"]:
            return True
        # Different native SNMP communities/users are preserved for Apstra.
        if item["service"] == "snmp":
            v = item["values"]
            if v["version"] == "v2c" and parts[:3] == ["snmp", "community", v["community"]]:
                return True
            if v["version"] == "v3" and ((parts[:6] == ["snmp", "v3", "usm", "local-engine", "user", v["username"]]) or
                    (parts[:2] == ["snmp", "v3"] and v["username"] in parts and "security-name" in parts)):
                return True
    return False


class Store:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.lock = threading.RLock()

    def connection(self):
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        key_path = self.directory / "settings.key"
        try:
            fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as f:
                f.write(Fernet.generate_key())
        self.cipher = Fernet(key_path.read_bytes())
        db = self.directory / "settings.sqlite3"
        con = sqlite3.connect(str(db))
        os.chmod(db, 0o600)
        con.execute("CREATE TABLE IF NOT EXISTS scopes (scope TEXT PRIMARY KEY, document BLOB NOT NULL)")
        return con

    def load(self, key):
        with self.connection() as con:
            row = con.execute("SELECT document FROM scopes WHERE scope=?", (key,)).fetchone()
        return json.loads(self.cipher.decrypt(row[0])) if row else {"templates": [], "applied": {}, "managed": {}, "revision": 0}

    def save(self, key, state):
        with self.connection() as con:
            blob = self.cipher.encrypt(json.dumps(state).encode())
            con.execute("INSERT OR REPLACE INTO scopes VALUES (?,?)", (key, blob))


class Manager:
    def __init__(self, store, session):
        self.store, self.session = store, session

    def switches(self, bp):
        nodes = self.session.get(bp + "/nodes?node_type=system").get("nodes", {})
        result = []
        for node_id, node in nodes.items():
            if node.get("role") in ROLES and node.get("system_type") != "server":
                result.append({"id": node_id, "label": node.get("label") or node_id,
                               "system_id": node.get("system_id"), "role": node.get("role")})
        return sorted(result, key=lambda x: x["label"])

    def plan(self, key, state, blueprint, template_id, remove=False):
        bp = "/blueprints/" + path_id(blueprint)
        template = next((t for t in state["templates"] if t["id"] == template_id), None)
        if not template:
            raise SettingsError("Template not found")
        selected = copy.deepcopy(template)
        if remove:
            selected["scope"], selected["switch_ids"] = "none", []
        desired = copy.deepcopy(state["applied"])
        desired[template_id] = selected
        templates = list(desired.values())
        switches = self.switches(bp)
        ids = {s["id"] for s in switches}
        if any(set(t["switch_ids"]) - ids for t in templates if t["scope"] == "specific"):
            raise SettingsError("An assigned switch no longer exists in this Blueprint")
        mapping = effective(templates, switches)
        service = template["service"]
        raw = self.session.get(bp + "/configlets").get("items", [])
        nodes = {x.get("label"): x for x in raw}
        if len(nodes) != len(raw):
            raise SettingsError("Duplicate Configlet labels must be resolved in Apstra first")
        catalog = self.session.get("/design/configlets").get("items", [])
        if isinstance(catalog, dict):
            catalog = list(catalog.values())
        catalogs = {x.get("display_name"): x for x in catalog}
        own = state["managed"]
        groups = {m["group"] for m in own.values()}
        operations, conflicts, affected = [], [], []
        paths = {}
        for t in templates:
            if t["service"] != service:
                continue
            label = "alm-" + digest([key, t["id"]])[:20]
            group = "alm_" + digest([key, t["id"]])[:16]
            targets = [s for s in switches if mapping[s["id"]].get(service, {}).get("id") == t["id"]]
            prior = own.get(t["id"], {})
            actual = nodes.get(label)
            if actual and not prior:
                conflicts.append("Untracked Configlet label collision: " + label)
            if actual and prior and canonical(actual) not in [prior.get("payload"), prior.get("pending_payload")] + prior.get("history", []):
                conflicts.append("Managed Configlet was changed outside this app: " + label)
            if label in catalogs and not prior:
                conflicts.append("Untracked catalog label collision: " + label)
            if label in catalogs and prior:
                current_catalog = canonical({"label": label, "condition": "", "configlet": catalogs[label]})["configlet"]
                known = [p["configlet"] for p in [prior.get("payload"), prior.get("pending_payload")] + prior.get("history", []) if p]
                if current_catalog not in known:
                    conflicts.append("Managed catalog Configlet was changed outside this app: " + label)
            if targets:
                for switch in targets:
                    if not switch["system_id"]:
                        conflicts.append(switch["label"] + ": switch has no assigned system")
                        continue
                    if switch["id"] not in paths:
                        config = self.session.get(bp + "/nodes/" + path_id(switch["id"]) + "/config-rendering").get("config")
                        paths[switch["id"]] = config_paths(config)
                        if not any(p[:1] == ["system"] for p in paths[switch["id"]]):
                            raise SettingsError("Junos rendering could not be verified for " + switch["label"])
                    if service_conflict(paths[switch["id"]], t, groups):
                        conflicts.append(switch["label"] + ": existing unmanaged " + service.upper() + " settings conflict")
                # Default is a live role selector, with explicit overrides excluded.
                excluded = [s["system_id"] for s in switches if mapping[s["id"]].get(service, {}).get("id") != t["id"] and s["system_id"]]
                if t["scope"] == "default":
                    condition = 'role in ["leaf", "spine", "superspine", "access"]'
                    if excluded:
                        condition += " and system_id not in " + json.dumps(excluded)
                else:
                    condition = "system_id in " + json.dumps([s["system_id"] for s in targets])
                text, negation = render(t, group)
                payload = {"label": label, "condition": condition, "configlet": {"display_name": label, "generators": [{"config_style": "junos", "section": "set_based_system", "template_text": text, "negation_template_text": negation}]}}
                action = "unchanged" if actual and canonical(actual) == payload else ("update" if actual else "create")
            else:
                payload = None
                action = "delete" if actual else "unchanged"
            affected.extend({"switch": s["label"], "id": s["id"], "template": t["name"], "source": "Default" if t["scope"] == "default" else "Override"} for s in targets)
            operations.append({"template_id": t["id"], "label": label, "group": group, "action": action,
                               "node_id": actual.get("id") if actual else None,
                               "catalog_id": (catalogs.get(label) or {}).get("id"), "payload": payload,
                               "previous": prior.get("payload")})
        version = self.session.get(bp + "/diff-status").get("staging_version")
        if version is None:
            raise SettingsError("Staging version unavailable")
        fingerprint = digest([state["revision"], desired, operations, version, paths])
        return {"operations": operations, "conflicts": sorted(set(conflicts)), "affected": affected,
                "effective": mapping, "desired": desired, "version": version, "fingerprint": fingerprint,
                "template_id": template_id, "remove": remove}

    def apply(self, key, state, blueprint, plan):
        bp = "/blueprints/" + path_id(blueprint)
        completed = []
        # Delete obsolete assignment first; retained snapshots allow retry after
        # partial failure. Never revert unrelated staged blueprint changes.
        for op in sorted(plan["operations"], key=lambda o: o["action"] != "delete"):
            tid = op["template_id"]
            managed = state["managed"].setdefault(tid, {"group": op["group"], "label": op["label"], "payload": op["previous"]})
            managed["pending_payload"] = op["payload"]
            state["last_error"] = "Apply is in progress or was interrupted. Preview and reconcile before Commit."
            self.store.save(key, state)
            phase = "assignment removal"
            try:
                if op["action"] == "delete":
                    self.session._write("DELETE", bp + "/configlets/" + path_id(op["node_id"]), None)
                elif op["action"] in {"create", "update"}:
                    phase = "catalog update"
                    catalog_body = dict(op["payload"]["configlet"], ref_archs=["two_stage_l3clos"])
                    if op["catalog_id"]:
                        self.session.put("/design/configlets/" + path_id(op["catalog_id"]), catalog_body)
                    else:
                        self.session.post("/design/configlets", catalog_body)
                    phase = "blueprint assignment"
                    if op["node_id"]:
                        self.session.put(bp + "/configlets/" + path_id(op["node_id"]), op["payload"])
                    else:
                        self.session.post(bp + "/configlets", op["payload"])
                # Verify graph read-back, tolerating the documented eventual consistency.
                phase = "assignment read-back"
                for attempt in range(12):
                    current = self.session.get(bp + "/configlets").get("items", [])
                    match = next((n for n in current if n.get("label") == op["label"]), None)
                    if ((op["payload"] is None and match is None) or
                            (match is not None and canonical(match) == op["payload"])):
                        break
                    if attempt == 11:
                        raise SettingsError("Configlet read-back not yet consistent")
                    time.sleep(0.5)
                if managed.get("payload") and managed["payload"] != op["payload"]:
                    managed["history"] = (managed.get("history", []) + [managed["payload"]])[-10:]
                managed["payload"] = op["payload"]
                managed.pop("pending_payload", None)
                self.store.save(key, state)
                completed.append({"label": op["label"], "action": op["action"]})
            except Exception as error:
                code = getattr(getattr(error, "response", None), "status_code", None)
                state["last_error"] = "Partial Apply: " + op["label"] + " at " + phase + (f" (HTTP {code})" if code else "") + ". Refresh and preview again; catalog objects are retained."
                self.store.save(key, state)
                raise SettingsError(state["last_error"])
        state["applied"] = plan["desired"]
        if plan["remove"]:
            for t in state["templates"]:
                if t["id"] == plan["template_id"]:
                    t["scope"], t["switch_ids"] = "none", []
        state["revision"] += 1
        state.pop("last_error", None)
        self.store.save(key, state)
        return {"state": "staged", "operations": completed}


def canonical(node):
    cfg = node.get("configlet") or {}
    return {"label": node.get("label"), "condition": node.get("condition"), "configlet": {
        "display_name": cfg.get("display_name"), "generators": [{k: g.get(k) or "" for k in
        ("config_style", "section", "template_text", "negation_template_text")} for g in cfg.get("generators", [])]}}


def register(app, get_session, directory):
    store = Store(directory)
    api = Blueprint("system_settings", __name__)
    root = "/api/pods/<pod_id>/blueprints/<blueprint_id>/system-settings"

    @api.errorhandler(SettingsError)
    def invalid(error):
        return jsonify(error=str(error)), 409

    @api.errorhandler(Exception)
    def failed(error):
        # Upstream exceptions may include rendered config and credentials.
        return jsonify(error="System Settings operation failed. Check Apstra availability and refresh; no automatic deployment was requested."), 502

    def key(pod, bp):
        return json.dumps([pod, bp])

    @api.route(root, methods=["GET"])
    def listing(pod_id, blueprint_id):
        with store.lock:
            state = store.load(key(pod_id, blueprint_id))
            manager = Manager(store, get_session(pod_id))
            bp = "/blueprints/" + path_id(blueprint_id)
            switches = manager.switches(bp)
            result = {"templates": [public_template(t) for t in state["templates"]], "switches": switches,
                      "effective": effective(list(state["applied"].values()), switches), "revision": state["revision"],
                      "last_error": state.get("last_error")}
            actual = {x.get("label"): canonical(x) for x in manager.session.get(bp + "/configlets").get("items", [])}
            diff = manager.session.get(bp + "/diff-status")
            deployed = diff.get("staging_version") is not None and diff.get("staging_version") == diff.get("deployed_version")
            for t in result["templates"]:
                saved = next(x for x in state["templates"] if x["id"] == t["id"])
                managed = state["managed"].get(t["id"], {})
                expected = managed.get("payload")
                if state["applied"].get(t["id"]) != saved:
                    t["status"] = "draft"
                elif expected and actual.get(managed.get("label")) != expected:
                    t["status"] = "drifted"
                elif not expected:
                    t["status"] = "unassigned" if saved["scope"] == "none" else "no-targets"
                else:
                    t["status"] = "deployed" if deployed else "staged"
            return jsonify(result)

    @api.route(root + "/templates", methods=["POST"])
    @api.route(root + "/templates/<template_id>", methods=["PUT"])
    def save(pod_id, blueprint_id, template_id=None):
        with store.lock:
            state = store.load(key(pod_id, blueprint_id))
            body = request.get_json(force=True)
            if body.get("revision") != state["revision"]:
                raise SettingsError("Settings changed. Reload before saving.")
            old = next((t for t in state["templates"] if t["id"] == template_id), None)
            if template_id and not old:
                raise SettingsError("Template not found")
            item = normalize(body, old)
            templates = [t for t in state["templates"] if t["id"] != item["id"]] + [item]
            validate_assignments(templates)
            state["templates"], state["revision"] = templates, state["revision"] + 1
            store.save(key(pod_id, blueprint_id), state)
            return jsonify(template=public_template(item), revision=state["revision"])

    @api.route(root + "/templates/<template_id>/secrets", methods=["POST"])
    def reveal_secrets(pod_id, blueprint_id, template_id):
        """Keep secrets write-only by default; reveal only after an explicit UI action."""
        with store.lock:
            state = store.load(key(pod_id, blueprint_id))
            template = next((t for t in state["templates"] if t["id"] == template_id), None)
            if not template:
                raise SettingsError("Template not found")
            if template["service"] != "snmp":
                raise SettingsError("Only SNMP templates contain revealable secrets")
            return jsonify(secrets={field: template["values"][field] for field in SECRET_FIELDS
                                    if field in template["values"]})

    @api.route(root + "/templates/<template_id>/preview", methods=["POST"])
    def preview(pod_id, blueprint_id, template_id):
        with store.lock:
            scope = key(pod_id, blueprint_id)
            state = store.load(scope)
            remove = (request.get_json(silent=True) or {}).get("remove_assignment", False) is True
            plan = Manager(store, get_session(pod_id)).plan(scope, state, blueprint_id, template_id, remove)
            token = store.cipher.encrypt(json.dumps({"scope": scope, "fingerprint": plan["fingerprint"], "template_id": template_id,
                                                     "remove": remove, "time": time.time()}).encode()).decode()
            changes = [{"action": o["action"], "label": o["label"], "before": redact_config(o["previous"]),
                        "after": redact_config(o["payload"])} for o in plan["operations"]]
            return jsonify(token=token, changes=changes, affected=plan["affected"], conflicts=plan["conflicts"], version=plan["version"])

    @api.route(root + "/templates/<template_id>/apply", methods=["POST"])
    def apply(pod_id, blueprint_id, template_id):
        with store.lock:
            scope = key(pod_id, blueprint_id)
            state = store.load(scope)
            try:
                token = json.loads(store.cipher.decrypt((request.get_json(force=True) or {}).get("token", "").encode()))
            except Exception:
                raise SettingsError("Preview is required before Apply")
            if token["scope"] != scope or token["template_id"] != template_id or time.time() - token["time"] > 300:
                raise SettingsError("Preview expired or targets changed. Preview again.")
            manager = Manager(store, get_session(pod_id))
            plan = manager.plan(scope, state, blueprint_id, template_id, token["remove"])
            if plan["conflicts"]:
                raise SettingsError("; ".join(plan["conflicts"]))
            if plan["fingerprint"] != token["fingerprint"]:
                raise SettingsError("Blueprint or settings changed since Preview. Preview again.")
            return jsonify(manager.apply(scope, state, blueprint_id, plan))

    app.register_blueprint(api)
    return store
