"""Blueprint-local VXLAN GBP intent compiler and Apstra Configlet reconciler.

The public seam is deliberately small: validate an intent, compile it into
prepare or policy Configlets, and register the blueprint-scoped Flask routes.
Saving is local, Preview is read-only, and Apply stages changes in Apstra only.
"""
import copy
import ipaddress
import json
import re
import time
import uuid

from flask import Blueprint, jsonify, request

from services.system_settings import Store, canonical, config_paths, digest, path_id


class MicrosegError(ValueError):
    pass


MATCH_TYPES = {"ipv4", "ipv6", "mac", "vlan", "interface", "interface_vlan"}
GBP_PATH_MARKERS = {"micro-segmentation", "gbp-src-tag", "gbp-dst-tag", "gbp-tag"}


def _text(value, field, pattern=r"[A-Za-z0-9_.:/+-]+", maximum=80):
    value = str(value or "").strip()
    if not value or len(value) > maximum or not re.fullmatch(pattern, value):
        raise MicrosegError("Invalid " + field)
    return value


def _identifier(value, field):
    return _text(value, field, r"[A-Za-z0-9_-]+", 64)


def _junos_object_name(value, field, maximum=63):
    """Turn a human label into a stable, readable Junos object name."""
    normalized = re.sub(r"[^A-Za-z0-9]+", "-", str(value or "").upper()).strip("-")
    return _text(normalized, field, r"[A-Za-z0-9-]+", maximum)


def _tag_id(value):
    return _identifier(value, "tag ID")


def _rule(raw, tags):
    kind = raw.get("match_type")
    if kind not in MATCH_TYPES:
        raise MicrosegError("Unsupported classification match type")
    item = {
        "id": _identifier(raw.get("id") or uuid.uuid4().hex, "rule ID"),
        "name": _text(raw.get("name") or "Rule", "rule name", r"[A-Za-z0-9_. /:+-]+"),
        "match_type": kind,
        "tag_id": _tag_id(raw.get("tag_id")),
    }
    if item["tag_id"] not in tags:
        raise MicrosegError("Classification rule references an unknown tag")
    try:
        if kind in {"ipv4", "ipv6"}:
            network = ipaddress.ip_network(str(raw.get("value") or ""), strict=False)
            if network.version != (4 if kind == "ipv4" else 6):
                raise ValueError
            item["value"] = str(network)
        elif kind == "mac":
            value = str(raw.get("value") or "").lower()
            if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", value):
                raise ValueError
            item["value"] = value
        elif kind == "vlan":
            vlan = int(raw.get("vlan_id", raw.get("value")))
            if not 1 <= vlan <= 4094:
                raise ValueError
            item["vlan_id"] = vlan
        elif kind == "interface":
            item["interface"] = _text(raw.get("interface", raw.get("value")), "interface", r"[a-z]+-[0-9/.:]+")
        else:
            item["interface"] = _text(raw.get("interface"), "interface", r"[a-z]+-[0-9/.:]+")
            vlan = int(raw.get("vlan_id"))
            if not 1 <= vlan <= 4094:
                raise ValueError
            item["vlan_id"] = vlan
    except (TypeError, ValueError):
        raise MicrosegError("Invalid " + kind + " classification value")
    return item


def validate_intent(body):
    """Return a canonical portable v1 intent or raise a user-facing error."""
    if not isinstance(body, dict):
        raise MicrosegError("Intent must be a JSON object")
    enforcement = body.get("enforcement", "egress")
    if enforcement not in {"egress", "ingress"}:
        raise MicrosegError("Enforcement must be egress or ingress")
    raw_tags = body.get("tags") or []
    if not isinstance(raw_tags, list) or len(raw_tags) > 64:
        raise MicrosegError("tags must be a list with at most 64 entries")
    tags, values, tag_ids = [], set(), set()
    for raw in raw_tags:
        if not isinstance(raw, dict):
            raise MicrosegError("Each GBP tag must be an object")
        try:
            if isinstance(raw.get("value"), bool):
                raise ValueError
            tag_value = int(raw.get("value"))
        except (TypeError, ValueError):
            raise MicrosegError("GBP tag value must be an integer")
        tag = {"id": _tag_id(raw.get("id") or uuid.uuid4().hex),
               "name": _text(raw.get("name"), "tag name", r"[A-Za-z0-9_. /:+-]+"),
               "value": tag_value,
               "description": str(raw.get("description") or "").strip()[:240]}
        if not 1 <= tag["value"] <= 65535:
            raise MicrosegError("GBP tag values must be 1–65535")
        if tag["id"] in tag_ids or tag["value"] in values:
            raise MicrosegError("GBP tag IDs and values must be unique")
        tag_ids.add(tag["id"]); values.add(tag["value"]); tags.append(tag)
    raw_profiles = body.get("profiles") or []
    if not isinstance(raw_profiles, list) or len(raw_profiles) > 64:
        raise MicrosegError("profiles must be a list with at most 64 entries")
    profiles, profile_ids, filter_bases = [], set(), set()
    for raw in raw_profiles:
        if not isinstance(raw, dict):
            raise MicrosegError("Each Classification Profile must be an object")
        profile_id = _identifier(raw.get("id") or uuid.uuid4().hex, "profile ID")
        if profile_id in profile_ids:
            raise MicrosegError("Profile IDs must be unique")
        profile_ids.add(profile_id)
        raw_rules = raw.get("rules") or []
        if not isinstance(raw_rules, list):
            raise MicrosegError("Profile rules must be a list")
        if any(not isinstance(rule, dict) for rule in raw_rules):
            raise MicrosegError("Each classification rule must be an object")
        rules = [_rule(r, tag_ids) for r in raw_rules]
        if len(rules) > 256 or len({r["id"] for r in rules}) != len(rules):
            raise MicrosegError("Profile rule IDs must be unique (maximum 256 rules)")
        # A profile does not identify an endpoint, so it cannot establish that
        # a MAC rule and an IP rule apply to the same host.  Their coexistence
        # is valid; Policy Preview emits an advisory when their tag sets differ.
        encapsulation = raw.get("encapsulation_style", "enterprise")
        if encapsulation not in {"enterprise", "service_provider"}:
            raise MicrosegError("Invalid encapsulation style")
        if any(r["match_type"] == "interface_vlan" for r in rules) and encapsulation != "service_provider":
            raise MicrosegError("Interface + VLAN classification requires confirmed Service Provider-style encapsulation")
        name = _text(raw.get("name"), "profile name", r"[A-Za-z0-9_. /:+-]+")
        filter_base = _junos_object_name(name, "profile filter name", maximum=56)
        if filter_base in filter_bases:
            raise MicrosegError("Classification Profile names must create unique Junos filter names")
        filter_bases.add(filter_base)
        profiles.append({"id": profile_id, "name": name, "filter_base": filter_base,
                         "encapsulation_style": encapsulation, "rules": rules})
    assignments = body.get("assignments") or {}
    if not isinstance(assignments, dict):
        raise MicrosegError("assignments must map switch IDs to profile IDs")
    clean_assignments = {}
    for switch_id, profile_id in assignments.items():
        switch_id = _text(switch_id, "switch ID", r"[A-Za-z0-9_.:@+-]+", 255)
        profile_id = _identifier(profile_id, "profile ID")
        if profile_id not in profile_ids:
            raise MicrosegError("Switch assignment references an unknown profile")
        clean_assignments[switch_id] = profile_id
    matrix = body.get("matrix") or {}
    if not isinstance(matrix, dict):
        raise MicrosegError("matrix must be an object")
    clean_matrix = {}
    for pair, action in matrix.items():
        try:
            source, destination = pair.split(":", 1)
        except ValueError:
            raise MicrosegError("Invalid matrix pair")
        if source not in tag_ids or destination not in tag_ids:
            raise MicrosegError("Matrix references an unknown tag")
        if action not in {"allow", "deny"}:
            raise MicrosegError("Matrix actions must be allow or deny")
        clean_matrix[source + ":" + destination] = action
    return {"schema_version": 1, "enforcement": enforcement,
            "policy_filter_name": _junos_object_name(body.get("policy_filter_name", "GBP-POLICY"),
                                                       "policy filter name", maximum=50),
            "tags": tags, "profiles": profiles, "assignments": dict(sorted(clean_assignments.items())),
            "matrix": clean_matrix}


def _grouped(group, lines):
    return "\n".join(["delete groups " + group] +
                      ["set groups " + group + " " + line for line in lines] +
                      ["set apply-groups " + group])


def _classification(profile, tags):
    tag_values = {t["id"]: t["value"] for t in tags}
    group = "alm_mseg_" + digest(profile["id"])[:12]
    filters = {"ipv4": profile["filter_base"] + "-IPV4",
               "ipv6": profile["filter_base"] + "-IPV6",
               "l2": profile["filter_base"] + "-L2"}
    lines = []
    used = set()
    for index, rule in enumerate(profile["rules"], 1):
        family = rule["match_type"] if rule["match_type"] in {"ipv4", "ipv6"} else "l2"
        name = filters[family]; used.add(name); term = "R%03d" % index
        prefix = f"firewall family any filter {name} term {term} from "
        if rule["match_type"] in {"ipv4", "ipv6"}:
            lines.append(prefix + f'ip-version {rule["match_type"]} address {rule["value"]}')
        elif rule["match_type"] == "mac":
            lines.append(prefix + "mac-address " + rule["value"])
        elif rule["match_type"] == "vlan":
            lines.append(prefix + "vlan-id " + str(rule["vlan_id"]))
        elif rule["match_type"] == "interface":
            lines.append(prefix + "interface " + rule["interface"])
        else:
            lines.append(prefix + "interface " + rule["interface"])
            lines.append(prefix + "vlan-id " + str(rule["vlan_id"]))
        lines.append(f"firewall family any filter {name} term {term} then gbp-tag {tag_values[rule['tag_id']]}")
    for name in sorted(used):
        if name in {filters["ipv4"], filters["ipv6"]}:
            lines.insert(0, f"firewall family any filter {name} no-longest-prefix-match")
        lines.insert(0, f"firewall family any filter {name} micro-segmentation")
    return group, _grouped(group, lines)


def _classification_warnings(intent):
    """Return advisory-only risks that cannot be proven from intent alone."""
    profiles = {profile["id"]: profile for profile in intent["profiles"]}
    warnings = []
    for profile_id in sorted(set(intent["assignments"].values())):
        profile = profiles[profile_id]
        ip_tags = {rule["tag_id"] for rule in profile["rules"]
                   if rule["match_type"] in {"ipv4", "ipv6"}}
        mac_tags = {rule["tag_id"] for rule in profile["rules"]
                    if rule["match_type"] == "mac"}
        if any(mac_tag != ip_tag for mac_tag in mac_tags for ip_tag in ip_tags):
            warnings.append(
                "Classification Profile %s has MAC and IP rules that can assign different GBP Tags. "
                "This is allowed, but do not let one endpoint match conflicting MAC and IP rules; "
                "QFX5120 classification can then be indeterminate." % profile["name"]
            )
    return warnings


def _prepare_signature(intent, targets=None):
    return {"enforcement": intent["enforcement"],
            "switch_ids": sorted(targets if targets is not None else intent["assignments"])}


def _prepared_for(signature, intent):
    return bool(signature and signature.get("enforcement") == intent["enforcement"] and
                set(intent["assignments"]).issubset(signature.get("switch_ids") or []))


def compile_intent(intent, phase, prepare_targets=None):
    """Compile canonical intent into logical Configlets without controller I/O."""
    intent = validate_intent(intent)
    if phase not in {"prepare", "policy"}:
        raise MicrosegError("phase must be prepare or policy")
    targets = sorted(prepare_targets if phase == "prepare" and prepare_targets is not None
                     else intent["assignments"])
    if not targets and phase == "prepare":
        raise MicrosegError("Enroll at least one switch before Preview")
    if not targets:
        # An empty policy is meaningful during reconciliation: all app-owned
        # policy/classification assignments must be removed while the sticky
        # hardware preparation Configlet remains untouched.
        return []
    if phase == "prepare":
        lines = ["chassis forwarding-options vxlan-gbp-profile"]
        if intent["enforcement"] == "ingress":
            lines.append("forwarding-options evpn-vxlan gbp ingress-enforcement")
        group = "alm_mseg_prepare"
        return [{"key": "prepare", "kind": "prepare", "targets": targets,
                 "configuration": _grouped(group, lines), "group": group}]
    tag_values = {t["id"]: t["value"] for t in intent["tags"]}
    policy_filter = intent["policy_filter_name"]
    counter_prefix = policy_filter[:-7] if policy_filter.endswith("-POLICY") else policy_filter
    lines = []
    for source in intent["tags"]:
        for destination in intent["tags"]:
            pair = source["id"] + ":" + destination["id"]
            action = "accept" if intent["matrix"].get(pair, "deny") == "allow" else "discard"
            term = "T-%s-%s" % (source["value"], destination["value"])
            counter = "%s-%s-%s" % (counter_prefix, source["value"], destination["value"])
            base = "firewall family any filter " + policy_filter + " term " + term
            lines.extend([base + " from gbp-src-tag " + str(tag_values[source["id"]]),
                          base + " from gbp-dst-tag " + str(tag_values[destination["id"]]),
                          base + " then count " + counter, base + " then " + action])
    lines.extend(["firewall family any filter %s term DEFAULT-DENY then count %s-DEFAULT-DENY" %
                  (policy_filter, counter_prefix),
                  "firewall family any filter %s term DEFAULT-DENY then discard" % policy_filter])
    policy_group = "alm_mseg_policy"
    compiled = [{"key": "policy", "kind": "policy", "targets": targets,
                 "configuration": _grouped(policy_group, lines), "group": policy_group}]
    for profile in intent["profiles"]:
        selected = sorted(s for s, p in intent["assignments"].items() if p == profile["id"])
        if selected:
            group, config = _classification(profile, intent["tags"])
            compiled.append({"key": "profile:" + profile["id"], "kind": "classification",
                             "profile_id": profile["id"], "targets": selected,
                             "configuration": config, "group": group})
    return compiled


def _default_state():
    return {"revision": 0, "draft": validate_intent({}), "applied": {}, "managed": {},
            "operations": [], "last_error": None}


def _load(store, key):
    state = store.load(key)
    if "draft" not in state:  # Store is shared with System Settings but keys are namespaced.
        return _default_state()
    # Schema v1 names were initially implicit. Recanonicalize on read so an
    # existing saved draft receives the explicit policy name and filter base
    # before its next Preview or Apply.
    state["draft"] = validate_intent(state["draft"])
    return state


def _version_tuple(value):
    match = re.search(r"(\d+)\.(\d+)", str(value or ""))
    return (int(match.group(1)), int(match.group(2))) if match else None


class Manager:
    def __init__(self, store, session):
        self.store, self.session = store, session

    def switches(self, bp):
        raw = self.session.get(bp + "/nodes?node_type=system").get("nodes") or {}
        try:
            inventory = self.session.get("/systems").get("items") or []
        except Exception:
            inventory = []
        facts_by_system = {}
        for item in inventory:
            facts = item.get("facts") or {}
            for identity in (item.get("device_key"), facts.get("serial_number"), item.get("id")):
                if identity:
                    facts_by_system[str(identity)] = facts
        redundancy = {}
        try:
            query = {"query": "node('redundancy_group',name='rg').out('composed_of_systems').node('system',name='s')"}
            for item in (self.session.post(bp + "/qe", query).get("items") or []):
                group = (item.get("rg") or {}).get("id")
                system = (item.get("s") or {}).get("id")
                if group and system:
                    redundancy[system] = group
        except Exception:
            # Older/test controllers may omit QE; a missing map is never
            # interpreted as proof that a Switch is standalone.
            pass
        result = []
        for node_id, node in raw.items():
            if node.get("role") != "leaf" or node.get("system_type") == "server":
                continue
            facts = facts_by_system.get(str(node.get("system_id") or ""), {})
            model = str(node.get("model") or node.get("platform") or node.get("device_profile") or
                        facts.get("hw_model") or facts.get("aos_hcl_model") or "")
            version = str(node.get("version") or node.get("os_version") or node.get("software_version") or
                          facts.get("os_version") or "")
            os_family = str(facts.get("os_family") or "")
            supported = ("QFX5120" in model.upper() and
                         bool(_version_tuple(version) and _version_tuple(version) >= (24, 4)) and
                         os_family.lower() in {"", "junos"})
            result.append({"id": node_id, "label": node.get("label") or node_id,
                           "system_id": node.get("system_id"), "model": model or "Unknown",
                           "version": version or "Unknown", "os_family": os_family or "Unknown",
                           "supported": supported,
                           "support_reason": ("Verified QFX5120 with Junos 24.4+" if supported else
                                              "Not verified as QFX5120 / Junos 24.4+. Staging is allowed; device commit may fail."),
                           "redundancy_group": redundancy.get(node_id) or node.get("redundancy_group_id")})
        return sorted(result, key=lambda item: item["label"])

    def _preflight(self, intent, switches):
        by_id = {s["id"]: s for s in switches}; conflicts, warnings = [], []
        selected = []
        for node_id in intent["assignments"]:
            switch = by_id.get(node_id)
            if not switch:
                conflicts.append(node_id + ": switch no longer exists")
            elif not switch["system_id"]:
                conflicts.append(switch["label"] + ": no assigned system")
            else:
                selected.append(switch)
                if not switch["supported"]:
                    warnings.append(switch["label"] + ": " + switch["support_reason"])
        groups = {}
        for switch in switches:
            if switch.get("redundancy_group"):
                groups.setdefault(switch["redundancy_group"], set()).add(switch["id"])
        selected_ids = set(intent["assignments"])
        for group, members in groups.items():
            if selected_ids.intersection(members) and not members.issubset(selected_ids):
                conflicts.append("Redundancy group %s must be enrolled as a complete set" % group)
            profiles = {intent["assignments"].get(member) for member in members if member in selected_ids}
            if len(profiles) > 1:
                conflicts.append("Redundancy group %s must use one Classification Profile" % group)
        return selected, conflicts, warnings

    def plan(self, key, state, blueprint, phase):
        intent = validate_intent(state["draft"])
        if (phase == "policy" and not intent["assignments"] and
                not any(name.startswith("policy:") and item.get("payload")
                        for name, item in state["managed"].items())):
            raise MicrosegError("Enroll at least one switch before Preview")
        bp = "/blueprints/" + path_id(blueprint)
        switches = self.switches(bp); selected, conflicts, warnings = self._preflight(intent, switches)
        if phase == "policy":
            warnings.extend(_classification_warnings(intent))
            profiles = {item["id"]: item for item in intent["profiles"]}
            for profile_id in sorted(set(intent["assignments"].values())):
                if not profiles[profile_id]["rules"]:
                    conflicts.append("Classification Profile %s has no classification rules" %
                                     profiles[profile_id]["name"])
        raw_nodes = self.session.get(bp + "/configlets").get("items") or []
        nodes = {item.get("label"): item for item in raw_nodes}
        if len(nodes) != len(raw_nodes):
            conflicts.append("Duplicate Configlet labels must be resolved in Apstra")
        raw_catalog = self.session.get("/design/configlets").get("items") or []
        if isinstance(raw_catalog, dict):
            raw_catalog = list(raw_catalog.values())
        catalog = {item.get("display_name"): item for item in raw_catalog}
        status = self.session.get(bp + "/diff-status")
        prepare_owner = state["managed"].get("prepare:prepare") or {}
        prepare_actual = nodes.get(prepare_owner.get("label"))
        synced = (status.get("staging_version") is not None and
                  status.get("staging_version") == status.get("deployed_version"))
        deployed_signature = None
        if (prepare_owner.get("payload") and prepare_actual and
                canonical(prepare_actual) == prepare_owner["payload"] and synced):
            deployed_signature = state.get("applied_prepare_signature")
            if not deployed_signature and state["applied"].get("prepare"):
                deployed_signature = _prepare_signature(state["applied"]["prepare"])
        verified_signature = state.get("prepared_verified")
        if not isinstance(verified_signature, dict):
            verified_signature = None
        if deployed_signature:
            if (verified_signature and
                    verified_signature.get("enforcement") == deployed_signature.get("enforcement")):
                verified_signature = _prepare_signature(
                    deployed_signature,
                    set(verified_signature.get("switch_ids") or []) |
                    set(deployed_signature.get("switch_ids") or []),
                )
            else:
                verified_signature = deployed_signature
        prepared = _prepared_for(verified_signature, intent)
        if phase == "policy" and not prepared:
            conflicts.append("Prepare Switches must be deployed and verified for the selected Switches and enforcement mode before Policy Apply")
        prepare_targets = None
        if phase == "prepare":
            prepare_targets = set(intent["assignments"])
            if (verified_signature and
                    verified_signature.get("enforcement") == intent["enforcement"]):
                # Hardware preparation is intentionally sticky. Removing policy
                # enrollment never removes the GBP forwarding profile.
                prepare_targets.update(verified_signature.get("switch_ids") or [])
        compiled = compile_intent(intent, phase, prepare_targets)
        operations, desired_keys = [], set()
        by_id = {s["id"]: s for s in switches}
        owned_groups = {entry.get("group") for entry in state["managed"].values()}
        checked = set()
        for item in compiled:
            item_key = phase + ":" + item["key"]; desired_keys.add(item_key)
            label = "alm-mseg-" + digest([key, item_key])[:20]
            targets = [by_id[node] for node in item["targets"] if node in by_id]
            system_ids = [s["system_id"] for s in targets if s.get("system_id")]
            payload = {"label": label, "condition": "system_id in " + json.dumps(system_ids),
                       "configlet": {"display_name": label, "generators": [{"config_style": "junos",
                         "section": "set_based_system", "template_text": item["configuration"],
                         "negation_template_text": ""}]}}
            actual = nodes.get(label); prior = state["managed"].get(item_key)
            if actual and not prior:
                conflicts.append("Untracked Configlet label collision: " + label)
            if actual and prior and canonical(actual) not in [prior.get("payload"), prior.get("pending_payload")] + prior.get("history", []):
                conflicts.append("Managed Configlet was changed outside this app: " + label)
            if label in catalog and not prior:
                conflicts.append("Untracked catalog label collision: " + label)
            if label in catalog and prior:
                current = canonical({"label": label, "condition": "", "configlet": catalog[label]})["configlet"]
                known = [p["configlet"] for p in [prior.get("payload"), prior.get("pending_payload")] + prior.get("history", []) if p]
                if current not in known:
                    conflicts.append("Managed catalog Configlet was changed outside this app: " + label)
            for switch in targets:
                if switch["id"] in checked:
                    continue
                checked.add(switch["id"])
                paths = config_paths(self.session.get(bp + "/nodes/" + path_id(switch["id"]) + "/config-rendering").get("config"))
                for path in paths:
                    test = path
                    if path[:1] == ["groups"]:
                        if len(path) > 1 and path[1] in owned_groups:
                            continue
                        test = path[2:]
                    if (test[:3] == ["chassis", "forwarding-options", "vxlan-gbp-profile"] or
                            test[:3] == ["forwarding-options", "evpn-vxlan", "gbp"] or
                            (test[:3] == ["firewall", "family", "any"] and any(marker in test for marker in GBP_PATH_MARKERS))):
                        conflicts.append(switch["label"] + ": unmanaged GBP configuration detected")
                        break
            action = "unchanged" if actual and canonical(actual) == payload else ("update" if actual else "create")
            operations.append({"key": item_key, "label": label, "group": item["group"], "payload": payload,
                               "previous": prior.get("payload") if prior else None,
                               "node_id": actual.get("id") if actual else None,
                               "catalog_id": (catalog.get(label) or {}).get("id"), "action": action,
                               "configuration": item["configuration"], "targets": [s["label"] for s in targets]})
        for item_key, prior in state["managed"].items():
            if item_key.startswith(phase + ":") and item_key not in desired_keys and prior.get("payload"):
                actual = nodes.get(prior["label"])
                operations.append({"key": item_key, "label": prior["label"], "group": prior["group"],
                                   "payload": None, "previous": prior["payload"],
                                   "node_id": actual.get("id") if actual else None,
                                   "catalog_id": (catalog.get(prior["label"]) or {}).get("id"),
                                   "action": "delete" if actual else "unchanged", "configuration": "", "targets": []})
        version = status.get("staging_version")
        if version is None:
            raise MicrosegError("Staging version unavailable")
        fingerprint = digest([state["revision"], phase, intent, operations, version])
        return {"phase": phase, "operations": operations, "conflicts": sorted(set(conflicts)),
                "warnings": sorted(set(warnings)),
                "switches": selected, "version": version, "fingerprint": fingerprint,
                "prepare_signature": (_prepare_signature(intent, prepare_targets)
                                      if phase == "prepare" else verified_signature)}

    def apply(self, key, state, blueprint, plan):
        bp = "/blueprints/" + path_id(blueprint); completed = []
        if plan["phase"] == "policy":
            # A policy Preview is only issued after the exact preparation has
            # been observed deployed; retain that evidence while policy staging
            # legitimately makes staging/deployed versions differ again.
            state["prepared_verified"] = plan["prepare_signature"]
            self.store.save(key, state)
        for op in sorted(plan["operations"], key=lambda value: value["action"] != "delete"):
            managed = state["managed"].setdefault(op["key"], {"label": op["label"], "group": op["group"],
                                                                  "payload": op["previous"], "history": []})
            managed["pending_payload"] = op["payload"]
            state["last_error"] = "MicroSegmentation Apply is incomplete. Retry or Undo before Commit."
            self.store.save(key, state)
            phase = "assignment removal"
            try:
                if op["action"] == "delete" and op["node_id"]:
                    self.session._write("DELETE", bp + "/configlets/" + path_id(op["node_id"]), None)
                elif op["action"] in {"create", "update"}:
                    phase = "catalog update"
                    catalog_body = dict(op["payload"]["configlet"], ref_archs=["two_stage_l3clos"])
                    if op["catalog_id"]:
                        self.session.put("/design/configlets/" + path_id(op["catalog_id"]), catalog_body)
                    else:
                        result = self.session.post("/design/configlets", catalog_body)
                        op["catalog_id"] = result.get("id")
                    phase = "blueprint assignment"
                    if op["node_id"]:
                        self.session.put(bp + "/configlets/" + path_id(op["node_id"]), op["payload"])
                    else:
                        result = self.session.post(bp + "/configlets", op["payload"])
                        op["node_id"] = result.get("id")
                phase = "assignment read-back"
                for attempt in range(12):
                    actual = next((n for n in self.session.get(bp + "/configlets").get("items", [])
                                   if n.get("label") == op["label"]), None)
                    if (op["payload"] is None and actual is None) or (actual and canonical(actual) == op["payload"]):
                        break
                    if attempt == 11:
                        raise MicrosegError("Configlet read-back not yet consistent")
                    time.sleep(0.5)
                if managed.get("payload") and managed["payload"] != op["payload"]:
                    managed["history"] = (managed.get("history", []) + [managed["payload"]])[-10:]
                managed.update(payload=op["payload"], node_id=op.get("node_id"), catalog_id=op.get("catalog_id"))
                managed.pop("pending_payload", None); self.store.save(key, state)
                completed.append({"label": op["label"], "action": op["action"]})
            except Exception as error:
                code = getattr(getattr(error, "response", None), "status_code", None)
                state["last_error"] = "Partial MicroSegmentation Apply at %s%s. Retry after Preview; no Blueprint-wide revert was run." % (phase, " (HTTP %s)" % code if code else "")
                state["operations"].append({"id": uuid.uuid4().hex, "phase": plan["phase"], "state": "partial", "completed": completed, "time": time.time()})
                self.store.save(key, state)
                raise MicrosegError(state["last_error"])
        state["applied"][plan["phase"]] = copy.deepcopy(state["draft"])
        if plan["phase"] == "prepare":
            state["applied_prepare_signature"] = plan["prepare_signature"]
        state["operations"].append({"id": uuid.uuid4().hex, "phase": plan["phase"], "state": "staged", "completed": completed, "time": time.time()})
        state["revision"] += 1; state["last_error"] = None; self.store.save(key, state)
        return {"state": "staged", "phase": plan["phase"], "operations": completed}

    def undo(self, key, state, blueprint):
        """Reconcile only the latest partial Apply back to its prior payloads."""
        partial = next((item for item in reversed(state.get("operations") or [])
                        if item.get("state") == "partial"), None)
        if not state.get("last_error") or not partial:
            raise MicrosegError("There is no incomplete MicroSegmentation Apply to Undo")
        completed = {item["label"]: item["action"] for item in partial.get("completed") or []}
        bp = "/blueprints/" + path_id(blueprint)
        nodes = {item.get("label"): item for item in self.session.get(bp + "/configlets").get("items", [])}
        raw_catalog = self.session.get("/design/configlets").get("items") or []
        if isinstance(raw_catalog, dict):
            raw_catalog = list(raw_catalog.values())
        catalog = {item.get("display_name"): item for item in raw_catalog}
        restored = []
        for managed in state["managed"].values():
            action = completed.get(managed.get("label"))
            pending = managed.get("pending_payload")
            if not pending and action in {None, "unchanged"}:
                continue
            current = managed.get("payload")
            if action in {"update", "delete"}:
                previous = (managed.get("history") or [None])[-1]
            elif action == "create":
                previous = None
            else:  # The failing operation did not update its ownership payload.
                previous = current
            expected = [value for value in (current, pending, previous) if value]
            actual_node = nodes.get(managed["label"])
            if actual_node and canonical(actual_node) not in expected:
                raise MicrosegError("Undo blocked by external Configlet drift: " + managed["label"])
            actual_catalog = catalog.get(managed["label"])
            if actual_catalog:
                current_catalog = canonical({"label": managed["label"], "condition": "",
                                             "configlet": actual_catalog})["configlet"]
                if expected and current_catalog not in [value["configlet"] for value in expected]:
                    raise MicrosegError("Undo blocked by external catalog drift: " + managed["label"])
            if previous:
                catalog_body = dict(previous["configlet"], ref_archs=["two_stage_l3clos"])
                if actual_catalog and current_catalog != previous["configlet"]:
                    self.session.put("/design/configlets/" + path_id(actual_catalog["id"]), catalog_body)
                elif not actual_catalog:
                    result = self.session.post("/design/configlets", catalog_body)
                    managed["catalog_id"] = result.get("id")
                if actual_node and canonical(actual_node) != previous:
                    self.session.put(bp + "/configlets/" + path_id(actual_node["id"]), previous)
                elif not actual_node:
                    result = self.session.post(bp + "/configlets", previous)
                    managed["node_id"] = result.get("id")
            elif actual_node:
                self.session._write("DELETE", bp + "/configlets/" + path_id(actual_node["id"]), None)
                managed["node_id"] = None
            history = managed.get("history") or []
            for value in (current, pending):
                if value and value != previous and value not in history:
                    history.append(value)
            managed["history"] = history[-10:]
            managed["payload"] = previous
            managed.pop("pending_payload", None)
            restored.append(managed["label"])
        partial["state"] = "undone"
        partial["undone_time"] = time.time()
        state["last_error"] = None
        state["revision"] += 1
        self.store.save(key, state)
        return {"state": "undone", "phase": partial.get("phase"), "configlets": restored}


def register(app, get_session, directory):
    store = Store(directory); api = Blueprint("microsegmentation", __name__)
    root = "/api/pods/<pod_id>/blueprints/<blueprint_id>/microsegmentation"

    def scope(pod, blueprint):
        return "microseg:" + json.dumps([pod, blueprint])

    @api.errorhandler(MicrosegError)
    def invalid(error): return jsonify(error=str(error)), 409

    @api.errorhandler(Exception)
    def failed(error):
        return jsonify(error="MicroSegmentation operation failed. Refresh controller state and retry; no deployment was requested."), 502

    @api.get(root)
    def listing(pod_id, blueprint_id):
        key = scope(pod_id, blueprint_id)
        with store.lock:
            state = _load(store, key); manager = Manager(store, get_session(pod_id))
            bp = "/blueprints/" + path_id(blueprint_id)
            switches = manager.switches(bp)
            actual = {x.get("label"): canonical(x) for x in manager.session.get(bp + "/configlets").get("items", [])}
            drift = [entry["label"] for entry in state["managed"].values() if entry.get("payload") and actual.get(entry["label"]) != entry["payload"]]
            controller = manager.session.get(bp + "/diff-status")
            synced = (controller.get("staging_version") is not None and
                      controller.get("staging_version") == controller.get("deployed_version"))
            prepared = state.get("prepared_verified") if isinstance(state.get("prepared_verified"), dict) else None
            prepare_owner = state["managed"].get("prepare:prepare") or {}
            if (synced and prepare_owner.get("payload") and
                    actual.get(prepare_owner.get("label")) == prepare_owner["payload"]):
                deployed = state.get("applied_prepare_signature")
                if deployed:
                    if prepared and prepared.get("enforcement") == deployed.get("enforcement"):
                        prepared = _prepare_signature(
                            deployed,
                            set(prepared.get("switch_ids") or []) | set(deployed.get("switch_ids") or []),
                        )
                    else:
                        prepared = deployed
            policy_current = state["applied"].get("policy") == state["draft"]
            drifted = bool(drift)
            for switch in switches:
                switch["counters_status"] = "Unavailable"
                switch["evidence"] = "No device telemetry; state is derived from Apstra rendered/staging data"
                if switch["id"] not in state["draft"]["assignments"]:
                    switch["status"] = "Not enrolled"
                elif state.get("last_error"):
                    switch["status"] = "Recovery required"
                elif drifted:
                    switch["status"] = "Drift"
                elif policy_current:
                    switch["status"] = "Deployed" if synced else "Staged"
                elif (prepared and prepared.get("enforcement") == state["draft"]["enforcement"] and
                      switch["id"] in (prepared.get("switch_ids") or [])):
                    switch["status"] = "Prepared"
                else:
                    switch["status"] = "Needs preparation"
            return jsonify(revision=state["revision"], draft=state["draft"], switches=switches,
                           applied=state["applied"], operations=state["operations"][-20:],
                           last_error=state.get("last_error"), drift=drift,
                           evidence="Rendered verified only; enforcement not tested")

    @api.put(root + "/draft")
    def save(pod_id, blueprint_id):
        key = scope(pod_id, blueprint_id)
        with store.lock:
            state = _load(store, key); body = request.get_json(force=True)
            if body.get("revision") != state["revision"]:
                raise MicrosegError("MicroSegmentation changed. Reload before saving.")
            state["draft"] = validate_intent(body); state["revision"] += 1
            store.save(key, state)
            return jsonify(revision=state["revision"], draft=state["draft"])

    @api.post(root + "/preview")
    def preview(pod_id, blueprint_id):
        key = scope(pod_id, blueprint_id)
        with store.lock:
            state = _load(store, key); phase = (request.get_json(silent=True) or {}).get("phase", "policy")
            plan = Manager(store, get_session(pod_id)).plan(key, state, blueprint_id, phase)
            token = store.cipher.encrypt(json.dumps({"scope": key, "phase": phase, "fingerprint": plan["fingerprint"],
                                                     "time": time.time()}).encode()).decode()
            return jsonify(token=token, phase=phase, version=plan["version"], conflicts=plan["conflicts"],
                           warnings=plan["warnings"],
                           switches=[{"id": s["id"], "label": s["label"]} for s in plan["switches"]],
                           configlets=[{"label": op["label"], "action": op["action"], "targets": op["targets"],
                                       "configuration": op["configuration"]} for op in plan["operations"]])

    @api.post(root + "/apply")
    def apply(pod_id, blueprint_id):
        key = scope(pod_id, blueprint_id)
        with store.lock:
            state = _load(store, key)
            try:
                token = json.loads(store.cipher.decrypt((request.get_json(force=True) or {}).get("token", "").encode()))
            except Exception:
                raise MicrosegError("Preview is required before Apply")
            if token.get("scope") != key or time.time() - token.get("time", 0) > 300:
                raise MicrosegError("Preview expired or belongs to another Blueprint")
            manager = Manager(store, get_session(pod_id)); plan = manager.plan(key, state, blueprint_id, token["phase"])
            if plan["conflicts"]:
                raise MicrosegError("; ".join(plan["conflicts"]))
            if plan["fingerprint"] != token.get("fingerprint"):
                raise MicrosegError("Blueprint or Draft changed since Preview. Preview again.")
            return jsonify(manager.apply(key, state, blueprint_id, plan))

    @api.post(root + "/undo")
    def undo(pod_id, blueprint_id):
        key = scope(pod_id, blueprint_id)
        with store.lock:
            state = _load(store, key)
            return jsonify(Manager(store, get_session(pod_id)).undo(key, state, blueprint_id))

    @api.get(root + "/export")
    def export(pod_id, blueprint_id):
        with store.lock:
            return jsonify(_load(store, scope(pod_id, blueprint_id))["draft"])

    @api.post(root + "/import")
    def import_draft(pod_id, blueprint_id):
        key = scope(pod_id, blueprint_id)
        with store.lock:
            state = _load(store, key); body = request.get_json(force=True)
            if body.get("schema_version") != 1:
                raise MicrosegError("Unsupported MicroSegmentation export schema")
            imported = validate_intent(dict(body, assignments={}))
            state["draft"] = imported; state["revision"] += 1; store.save(key, state)
            return jsonify(revision=state["revision"], draft=imported)

    app.register_blueprint(api)
    return store
