"""
Apstra Lab Monitor — Multi-POD Flask WebUI
Monitors up to 8 Apstra PODs simultaneously for teaching labs.

Usage:
  1. Edit pods.yaml with your POD IPs and credentials
  2. python3 app.py
  3. Open http://localhost:8080
"""

import os
import time
import threading
import re
import copy
import json
from datetime import datetime, timezone
from urllib.parse import quote
from concurrent.futures import ThreadPoolExecutor, as_completed

from flask import Flask, render_template, jsonify, request

from apstra_client import ApstraSession, ApstraSessionPool, as_items, load_pods, safe_get
from audit import setup_audit_logger
from config import (
    APP_TOKEN,
    APSTRA_VERIFY,
    AUDIT_LOG_FILE,
    BACKUP_DIR,
    FLASK_PORT,
    MAX_WORKERS,
    PODS_CONFIG,
    POD_REGISTRY_DIR,
    SCHEDULE_FILE,
)
from security import register_security_hooks
from services import backup as backup_service
from services.system_settings import canonical as canonical_configlet
from services.system_settings import register as register_system_settings, redact_config
from services.microsegmentation import register as register_microsegmentation
from services.pod_registry import PodRegistry, PodRegistryError


app = Flask(__name__)
audit_logger = setup_audit_logger(AUDIT_LOG_FILE)
register_security_hooks(app, APP_TOKEN, audit_logger)

# ─── Load POD configuration / Apstra session pool ─────────────────────────────
# YAML is a read-only bootstrap source. Runtime clusters live in an encrypted
# registry so UI-provided credentials never modify pods.yaml.
pod_registry = PodRegistry(POD_REGISTRY_DIR)
PODS = load_pods(PODS_CONFIG)
for runtime_pod in pod_registry.pods():
    if not any(
        pod.get("id") == runtime_pod["id"]
        or str(pod.get("host", "")).rstrip("/").removesuffix("/api") == runtime_pod["host"]
        for pod in PODS
    ):
        PODS.append(runtime_pod)
pod_lock = threading.RLock()
session_pool = ApstraSessionPool(PODS, MAX_WORKERS, verify=APSTRA_VERIFY)
get_session = session_pool.get_session
init_sessions = session_pool.init_sessions
_sessions = session_pool.sessions
settings_store = register_system_settings(app, get_session, os.environ.get("SYSTEM_SETTINGS_DIR", ".system_settings"))
microseg_store = register_microsegmentation(app, get_session, os.environ.get("SYSTEM_SETTINGS_DIR", ".system_settings"))


# ─── Apstra DB Backup / Restore over SSH ─────────────────────────────────────
def read_backup_schedules():
    return backup_service.read_backup_schedules(SCHEDULE_FILE)


def write_backup_schedules(schedules):
    return backup_service.write_backup_schedules(SCHEDULE_FILE, schedules)


def list_local_backups():
    return backup_service.list_local_backups(BACKUP_DIR)


def run_apstra_db_backup(host, username, password, port=22, source="manual"):
    return backup_service.run_apstra_db_backup(BACKUP_DIR, host, username, password, port, source)


def run_apstra_db_restore(host, username, password, backup_file, port=22):
    return backup_service.run_apstra_db_restore(BACKUP_DIR, host, username, password, backup_file, port)


def new_backup_job(kind, fn, *args, **kwargs):
    return backup_service.new_backup_job(kind, fn, *args, **kwargs)


def backup_scheduler_loop():
    return backup_service.backup_scheduler_loop(BACKUP_DIR, SCHEDULE_FILE)


def as_int(value, default=None):
    if value in (None, ""):
        return default
    return int(value)


def natural_interface_key(value):
    return [
        int(part) if part.isdigit() else part.lower()
        for part in re.split(r"(\d+)", value or "")
    ]


def split_list(value):
    if not value:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [v.strip() for v in str(value).replace("\n", ",").split(",") if v.strip()]


def read_blueprint_diff_status(session, blueprint_id):
    return session.get(f"/blueprints/{blueprint_id}/diff-status")


def clean_blueprint_validation(session, blueprint_id):
    # Validation's document version is NOT the graph staging_version.
    errors = session.get(f"/blueprints/{blueprint_id}/errors")
    meta = session.get(f"/blueprints/{blueprint_id}/meta/errors")
    return (errors.get("errors_count") == 0 and errors.get("warnings_count") == 0
            and meta.get("version") is not None and errors.get("version") == meta["version"])


def assign_resource_group(session, blueprint_id, resource_type, group_name, pool_ids):
    clean_pool_ids = [pool_id for pool_id in pool_ids if pool_id]
    if not clean_pool_ids:
        raise ValueError("At least one resource pool must be selected")
    encoded_group = quote(group_name, safe="")
    body = {"pool_ids": clean_pool_ids}
    updated = session.put(f"/blueprints/{blueprint_id}/resource_groups/{resource_type}/{encoded_group}", body)
    read_back = session.get(f"/blueprints/{blueprint_id}/resource_groups/{resource_type}/{encoded_group}")
    return {"updated": updated, "read_back": read_back, "payload": body}


# ── Predefined Configlets ─────────────────────────────────────────────────────
MIRROR_LOCAL_TEMPLATE = """{% if "mirror-source" in (interface.values() | map(attribute="tags") | join(",")) and
      "mirror-output" in (interface.values() | map(attribute="tags") | join(",")) %}

forwarding-options {
    analyzer {
        LOCAL-SPAN {
            input {
                ingress {
{% for if_name, if_param in interface.items() %}
{% if "mirror-source" in (if_param["tags"] | default([])) %}
                    interface {{ if_param["intfName"] }}.0;
{% endif %}
{% endfor %}
                }
                egress {
{% for if_name, if_param in interface.items() %}
{% if "mirror-source" in (if_param["tags"] | default([])) %}
                    interface {{ if_param["intfName"] }}.0;
{% endif %}
{% endfor %}
                }
            }
            output {
{% for if_name, if_param in interface.items() %}
{% if "mirror-output" in (if_param["tags"] | default([])) %}
                interface {{ if_param["intfName"] }}.0;
{% endif %}
{% endfor %}
            }
        }
    }
}

interfaces {
{% for if_name, if_param in interface.items() %}
{% if "mirror-output" in (if_param["tags"] | default([])) %}
    {{ if_param["intfName"] }} {
        unit 0 {
            delete: family inet;
            family ethernet-switching;
        }
    }
{% endif %}
{% endfor %}
}

{% endif %}"""

MIRROR_REMOTE_TEMPLATE = """{% if "mirror-source" in (interface.values() | map(attribute="tags") | join(",")) %}

forwarding-options {
    analyzer {
        REMOTE-SPAN {
            input {
                ingress {
{% for if_name, if_param in interface.items() %}
{% if "mirror-source" in (if_param["tags"] | default([])) %}
                    interface {{ if_param["intfName"] }}.0;
{% endif %}
{% endfor %}
                }
                egress {
{% for if_name, if_param in interface.items() %}
{% if "mirror-source" in (if_param["tags"] | default([])) %}
                    interface {{ if_param["intfName"] }}.0;
{% endif %}
{% endfor %}
                }
            }
            output {
                ip-address {{ output_ip_address }};
            }
        }
    }
}

{% endif %}"""

MIRROR_SELECTIVE_TEMPLATE = """{% set cfg = mirror_filter_config | default({}) %}
{% set filter_name = cfg.get('filter_name', 'MIRROR-SELECTIVE') %}
{% set group_name = cfg.get('group_name') %}
{% set interfaces = cfg.get('interfaces', []) %}
{% set analyzer = cfg.get('analyzer') %}
{% set terms = cfg.get('terms', []) %}
{% set final_term = cfg.get('final_term_name', 'ACCEPT-OTHER-TRAFFIC') %}
{% set prefix = ('set groups ' ~ group_name ~ ' ') if group_name else 'set ' %}

{% for if_name in interfaces %}
set interfaces {{ if_name }} unit 0 family ethernet-switching filter input {{ filter_name }}
{% endfor %}

{% if analyzer and analyzer.get('instance_name') and analyzer.get('output_interface') %}
set forwarding-options port-mirroring instance {{ analyzer.get('instance_name') }} family ethernet-switching output interface {{ analyzer.get('output_interface') }}
{% endif %}

{% for term in terms %}
{% if term.get('source_ip') %}
{{ prefix }}firewall family ethernet-switching filter {{ filter_name }} term {{ term.get('name') }} from ip-source-address {{ term.get('source_ip') }}
{% endif %}
{% if term.get('dest_ip') %}
{{ prefix }}firewall family ethernet-switching filter {{ filter_name }} term {{ term.get('name') }} from ip-destination-address {{ term.get('dest_ip') }}
{% endif %}
{% if term.get('protocol') %}
{{ prefix }}firewall family ethernet-switching filter {{ filter_name }} term {{ term.get('name') }} from ip-protocol {{ term.get('protocol') }}
{% endif %}
{% if term.get('source_port') %}
{{ prefix }}firewall family ethernet-switching filter {{ filter_name }} term {{ term.get('name') }} from source-port {{ term.get('source_port') }}
{% endif %}
{% if term.get('dest_port') %}
{{ prefix }}firewall family ethernet-switching filter {{ filter_name }} term {{ term.get('name') }} from destination-port {{ term.get('dest_port') }}
{% endif %}
{{ prefix }}firewall family ethernet-switching filter {{ filter_name }} term {{ term.get('name') }} then accept
{% if term.get('mirror') and analyzer and analyzer.get('instance_name') %}
{{ prefix }}firewall family ethernet-switching filter {{ filter_name }} term {{ term.get('name') }} then port-mirror-instance {{ analyzer.get('instance_name') }}
{% endif %}
{% if term.get('count') %}
{{ prefix }}firewall family ethernet-switching filter {{ filter_name }} term {{ term.get('name') }} then count {{ term.get('name') }}
{% endif %}
{% endfor %}

{{ prefix }}firewall family ethernet-switching filter {{ filter_name }} term {{ final_term }} then accept

{% if group_name %}
set apply-groups {{ group_name }}
{% endif %}"""

NETWORK_ISOLATION_TEMPLATE = """
protocols {
    network-isolation {
        group network-isolation {
            detection {
                hold-time {
                    up 30000;
                }
                service-tracking core-isolation;
            }
            service-tracking-action link-down;
        }
    }
}
"""

BGP_LOCAL_PREF_TEMPLATE = """{% if localpref_bgp_peers %}
policy-options {
{% for session_name, session in bgp_sessions.items() %}
{% if session.role == "leaf_router" and session.dest_ip in localpref_bgp_peers %}
    policy-statement APSTRA-LOCALPREF-{{ localpref_bgp_peers[session.dest_ip] }}-{{ session.dest_ip | replace('.', '-') }} {
        term set-local-pref {
            then {
                local-preference {{ localpref_bgp_peers[session.dest_ip] }};
                next policy;
            }
        }
    }
{% endif %}
{% endfor %}
}
routing-instances {
{% for session_name, session in bgp_sessions.items() %}
{% if session.role == "leaf_router" and session.dest_ip in localpref_bgp_peers %}
    {{ session.vrf_name }} {
        protocols {
            bgp {
                group l3rtr {
                    neighbor {{ session.dest_ip }} {
                        import [ APSTRA-LOCALPREF-{{ localpref_bgp_peers[session.dest_ip] }}-{{ session.dest_ip | replace('.', '-') }} {{ session.route_map_in }} ];
                    }
                }
            }
        }
    }
{% endif %}
{% endfor %}
}
{% endif %}"""

BGP_AS_PREPEND_TEMPLATE = """{% set peers = as_prepend_bgp_peers | default({}) %}
{% if peers is mapping and peers.get("vrf") %}
policy-options {
{% for session_name, session in bgp_sessions.items() %}
{% set prepend_value = peers.get(session.dest_ip) %}
{% set prepend_vrf = peers.get("vrf") %}
{% if session.role == "leaf_router" and prepend_vrf == session.vrf_name and prepend_value is string and prepend_value | trim and (prepend_value | replace(" ", "") | int) > 0 %}
    policy-statement APSTRA-ASPREPEND-{{ session.dest_ip | replace('.', '-') }} {
        term prepend {
            then {
                as-path-prepend "{{ prepend_value | trim }}";
                next policy;
            }
        }
    }
{% endif %}
{% endfor %}
}
routing-instances {
{% for session_name, session in bgp_sessions.items() %}
{% set prepend_value = peers.get(session.dest_ip) %}
{% set prepend_vrf = peers.get("vrf") %}
{% if session.role == "leaf_router" and prepend_vrf == session.vrf_name and prepend_value is string and prepend_value | trim and (prepend_value | replace(" ", "") | int) > 0 %}
    {{ session.vrf_name }} {
        protocols {
            bgp {
                group l3rtr {
                    neighbor {{ session.dest_ip }} {
                        export [ APSTRA-ASPREPEND-{{ session.dest_ip | replace('.', '-') }} {{ session.route_map_out }} ];
                    }
                }
            }
        }
    }
{% endif %}
{% endfor %}
}
{% endif %}"""

PREDEFINED_CONFIGLETS = [
    {
        "id": "mirror-local",
        "label": "Mirror Local",
        "description": "Local SPAN. Uses interface tags mirror-source and mirror-output.",
        "condition": 'role in ["leaf"]',
        "configlet": {
            "display_name": "Mirror Local",
            "generators": [{
                "config_style": "junos",
                "section": "system",
                "template_text": MIRROR_LOCAL_TEMPLATE,
                "negation_template_text": "",
                "render_style": "standard",
            }],
        },
    },
    {
        "id": "mirror-remote",
        "label": "Mirror Remote",
        "description": "Remote SPAN. Uses mirror-source tag and output_ip_address property.",
        "condition": 'role in ["leaf"]',
        "property_set": {
            "label": "Mirror Remote Properties",
            "values": {"output_ip_address": "10.255.255.1"},
        },
        "configlet": {
            "display_name": "Mirror Remote",
            "generators": [{
                "config_style": "junos",
                "section": "system",
                "template_text": MIRROR_REMOTE_TEMPLATE,
                "negation_template_text": "",
                "render_style": "standard",
            }],
        },
    },
    {
        "id": "mirror-selective",
        "label": "Mirror Selective",
        "description": "Selective L2 mirror filter using mirror_filter_config property values.",
        "condition": 'role in ["leaf"]',
        "property_set": {
            "label": "Mirror Selective Properties",
            "values": {
                "mirror_filter_config": {
                    "filter_name": "MIRROR-SELECTIVE",
                    "group_name": "FILTER-BY-SRC-IP",
                    "interfaces": ["xe-0/0/0"],
                    "analyzer": {
                        "instance_name": "SCB-MIRROR",
                        "output_interface": "xe-0/0/50:0.0",
                    },
                    "terms": [{
                        "name": "FILTER-BY-SRC-IP",
                        "source_ip": "10.192.253.251/32",
                        "mirror": True,
                        "count": True,
                    }],
                    "final_term_name": "ACCEPT-OTHER-TRAFFIC",
                }
            },
        },
        "configlet": {
            "display_name": "Mirror Selective",
            "generators": [{
                "config_style": "junos",
                "section": "set_based_system",
                "template_text": MIRROR_SELECTIVE_TEMPLATE,
                "negation_template_text": "",
                "render_style": "standard",
            }],
        },
    },
    {
        "id": "network-isolation",
        "label": "Network Isolation",
        "description": "Junos network-isolation service-tracking profile.",
        "condition": 'role in ["leaf"]',
        "configlet": {
            "display_name": "Network Isolation",
            "generators": [{
                "config_style": "junos",
                "section": "system",
                "template_text": NETWORK_ISOLATION_TEMPLATE,
                "negation_template_text": "",
                "render_style": "standard",
            }],
        },
    },
    {
        "id": "bgp-local-pref",
        "label": "BGP LocalPref from CT Tags",
        "description": "Inbound BGP local-pref overlay. Edit localpref_bgp_peers to map peer IPs to local preference values.",
        "condition": 'label in ["leaf1", "leaf2"]',
        "property_set": {
            "label": "BGP LocalPref from CT Tags",
            "label_template": "BGP LocalPref from CT Tags - {blueprint_id}",
            "values": {
                "localpref_bgp_peers": {
                    "10.20.20.2": 200,
                    "10.20.20.6": 100,
                }
            },
        },
        "configlet": {
            "display_name": "BGP LocalPref from CT Tags",
            "generators": [{
                "config_style": "junos",
                "section": "system",
                "template_text": BGP_LOCAL_PREF_TEMPLATE,
                "negation_template_text": "",
                "render_style": "standard",
            }],
        },
    },
    {
        "id": "bgp-as-prepend",
        "label": "BGP AS Prepend from CT Tags",
        "description": "Outbound BGP AS-path prepend overlay. Use CT tag AS-Prepend and edit as_prepend_bgp_peers peer/vrf values.",
        "condition": 'label in ["leaf2"]',
        "property_set": {
            "label": "BGP AS Prepend from CT Tags",
            "label_template": "BGP AS Prepend from CT Tags - {blueprint_id}",
            "values": {
                "as_prepend_bgp_peers": {
                    "10.20.20.6": "65000 65000 65000",
                    "vrf": "red",
                }
            },
        },
        "configlet": {
            "display_name": "BGP AS Prepend from CT Tags",
            "generators": [{
                "config_style": "junos",
                "section": "system",
                "template_text": BGP_AS_PREPEND_TEMPLATE,
                "negation_template_text": "",
                "render_style": "standard",
            }],
        },
    },
]
PREDEFINED_CONFIGLETS_BY_ID = {p["id"]: p for p in PREDEFINED_CONFIGLETS}


def catalog_configlet_map(session):
    """Design > Configlets (global catalog), keyed by display_name."""
    items = as_items(session.get("/design/configlets"))
    out = {}
    for item in items:
        name = item.get("display_name")
        if name:
            out[name] = item
    return out


def configlet_catalog_payload_from_preset(preset):
    payload = copy.deepcopy(preset["configlet"])
    payload.setdefault("ref_archs", ["two_stage_l3clos"])
    return payload


def sync_predefined_configlet_to_catalog(session, preset_id):
    """Create/update this preset in the global Design configlet catalog only.
    Does NOT touch any blueprint — assigning it to a blueprint is a manual
    step the user does afterward in Apstra."""
    preset = PREDEFINED_CONFIGLETS_BY_ID.get(preset_id)
    if not preset:
        raise ValueError(f"Unknown configlet preset: {preset_id}")
    payload = configlet_catalog_payload_from_preset(preset)
    existing = catalog_configlet_map(session).get(preset["configlet"]["display_name"])
    if existing:
        catalog_id = existing.get("id")
        session.put(f"/design/configlets/{catalog_id}", payload)
        action = "updated"
    else:
        created = session.post("/design/configlets", payload)
        catalog_id = created.get("id")
        action = "created"
    return {
        "preset_id": preset_id,
        "label": preset["label"],
        "catalog_id": catalog_id,
        "action": action,
    }


def remove_predefined_configlet_from_catalog(session, preset_id):
    preset = PREDEFINED_CONFIGLETS_BY_ID.get(preset_id)
    if not preset:
        raise ValueError(f"Unknown configlet preset: {preset_id}")
    existing = catalog_configlet_map(session).get(preset["configlet"]["display_name"])
    removed = False
    catalog_id = None
    if existing:
        catalog_id = existing.get("id")
        session._write("DELETE", f"/design/configlets/{catalog_id}", None)
        removed = True
    return {
        "preset_id": preset_id,
        "label": preset["label"],
        "catalog_id": catalog_id,
        "removed": removed,
    }


def leaf_loopback_group_name(security_zone_id):
    return f"sz:{security_zone_id},leaf_loopback_ips"


def speed_label(speed):
    if isinstance(speed, dict):
        value = speed.get("value")
        unit = speed.get("unit") or ""
        return f"{value}{unit}" if value is not None else ""
    return str(speed or "")


def iter_nested_dicts(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from iter_nested_dicts(child)
    elif isinstance(value, list):
        for child in value:
            yield from iter_nested_dicts(child)


def used_switch_ports(link_data):
    used = set()
    for item in iter_nested_dicts(link_data):
        if isinstance(item.get("interface"), dict) and isinstance(item.get("system"), dict):
            system_id = item["system"].get("id")
            if_name = item["interface"].get("if_name")
            if system_id and if_name:
                used.add((str(system_id), str(if_name)))
        if "if_name" not in item:
            continue
        system_id = item.get("system_id") or item.get("node_id")
        if_name = item.get("if_name")
        if system_id and if_name:
            used.add((str(system_id), str(if_name)))
    return used


# ── Add Port: approved logical-device catalog + speed-matched port discovery ──
# Only these four logical devices are offered. link_count drives exact link enforcement.
ADD_PORT_CATALOG = [
    {"id": "AOS-1x1-1",  "speed": "1G",  "link_count": 1},
    {"id": "AOS-2x1-1",  "speed": "1G",  "link_count": 2},
    {"id": "AOS-1x10-1", "speed": "10G", "link_count": 1},
    {"id": "AOS-2x10-1", "speed": "10G", "link_count": 2},
]
ADD_PORT_BY_ID = {d["id"]: d for d in ADD_PORT_CATALOG}


def fetch_approved_logical_devices(session):
    """Return the four approved logical devices from the GLOBAL design catalog,
    each with id, display_name, speed, link_count, and the full object for payloads.
    Raises if any required device is missing."""
    catalog = {ld.get("display_name") or ld.get("id"): ld
               for ld in as_items(safe_get(session, "/design/logical-devices", {}))}
    out = []
    missing = []
    for spec in ADD_PORT_CATALOG:
        full = catalog.get(spec["id"])
        if not full:
            missing.append(spec["id"])
            continue
        out.append({
            "id": spec["id"],
            "display_name": spec["id"],
            "speed": spec["speed"],
            "link_count": spec["link_count"],
            "full": full,
        })
    if missing:
        raise ValueError("Required logical device(s) unavailable in design catalog: " + ", ".join(missing))
    return out


def build_port_transform_index(device_profiles):
    """by_profile[profile_id] = { if_name: {"port_id": int, "transforms": [{transformation_id, speed}]} }.
    Keeps the physical port_id and every transformation so we can speed-match and
    dedupe alternate transformations of the same physical port."""
    by_profile = {}
    for profile in as_items(device_profiles):
        profile_ids = [p for p in (profile.get("id"), profile.get("device_profile_id")) if p]
        if not profile_ids:
            continue
        by_if = {}
        for port in profile.get("ports") or []:
            port_id = port.get("port_id")
            for transform in port.get("transformations") or []:
                tid = transform.get("transformation_id")
                for iface in transform.get("interfaces") or []:
                    name = iface.get("name")
                    if not name or (iface.get("state") or "active") != "active":
                        continue
                    entry = by_if.setdefault(name, {"port_id": port_id, "transforms": []})
                    if not any(t["transformation_id"] == tid for t in entry["transforms"]):
                        entry["transforms"].append({
                            "transformation_id": tid,
                            "speed": speed_label(iface.get("speed")),
                        })
        for profile_id in profile_ids:
            by_profile[profile_id] = by_if
    return by_profile


def _leaf_rack_map(session, blueprint_id):
    """leaf_id -> {rack_id, rack_label} using the racks endpoint (leafs[] per rack)."""
    out = {}
    for rack in as_items(safe_get(session, f"/blueprints/{blueprint_id}/racks", {})):
        rid = rack.get("rack_id") or rack.get("id")
        rlabel = rack.get("label") or rid
        for leaf in rack.get("leafs") or []:
            lid = leaf.get("id")
            if lid:
                out[lid] = {"rack_id": rid, "rack_label": rlabel}
    return out


def discover_add_ports(session, blueprint_id, speed=None):
    """Free, server-capable leaf ports. One row per (leaf, if_name) that offers the
    requested speed, carrying physical port_id and rack for grouping/validation.
    If speed is None, returns all candidate speeds per port instead of a chosen one."""
    nodes = (safe_get(session, f"/blueprints/{blueprint_id}/nodes?node_type=system", {}).get("nodes") or {})
    leaf_nodes = {nid: n for nid, n in nodes.items() if (n or {}).get("role") == "leaf"}
    rack_map = _leaf_rack_map(session, blueprint_id)

    assignments = safe_get(session, f"/blueprints/{blueprint_id}/experience/web/interface-map-assignments", {})
    if not assignments:
        assignments = safe_get(session, f"/blueprints/{blueprint_id}/interface-map-assignments", {})
    interface_maps = safe_get(session, f"/blueprints/{blueprint_id}/experience/web/interface-maps", {})
    device_profiles = safe_get(session, f"/blueprints/{blueprint_id}/experience/web/device-profiles", {})
    links_digest = safe_get(session, f"/blueprints/{blueprint_id}/experience/web/switch-server-links-digest", {})
    cabling_map = safe_get(session, f"/blueprints/{blueprint_id}/experience/web/cabling-map", {})
    used = used_switch_ports(links_digest) | used_switch_ports(cabling_map)
    transform_idx = build_port_transform_index(device_profiles)

    im_by_id = {}
    for im in as_items(interface_maps):
        im_id = im.get("id") or im.get("interface_map_id")
        if im_id:
            im_by_id[im_id] = im

    assignment_items = as_items(assignments)
    if isinstance(assignments, dict) and isinstance(assignments.get("assignments"), dict):
        assignment_items = [{"node_id": n, "interface_map_id": m}
                            for n, m in assignments.get("assignments", {}).items()]

    rows = []
    seen_port = set()  # (system_id, port_id) — physical port dedupe
    for assignment in assignment_items:
        node_id = assignment.get("node_id") or assignment.get("system_id") or assignment.get("id")
        if node_id not in leaf_nodes:
            continue
        im_id = assignment.get("interface_map_id") or assignment.get("interface_map")
        if isinstance(im_id, dict):
            im_id = im_id.get("id") or im_id.get("interface_map_id")
        im = im_by_id.get(im_id) or (assignment.get("interface_map") if isinstance(assignment.get("interface_map"), dict) else {})
        device_profile_id = im.get("device_profile_id") or assignment.get("device_profile_id")
        prof = transform_idx.get(device_profile_id, {})
        label = leaf_nodes[node_id].get("label") or node_id
        rack = rack_map.get(node_id, {"rack_id": "", "rack_label": "?"})

        for iface in im.get("interfaces") or []:
            if not any(r in ("generic", "server") for r in (iface.get("roles") or [])):
                continue
            if_name = iface.get("name")
            if not if_name or (node_id, if_name) in used:
                continue
            info = prof.get(if_name)
            if not info:
                continue
            port_id = info.get("port_id")
            if (node_id, port_id) in seen_port:
                continue
            transforms = info.get("transforms") or []
            if speed is not None:
                match = next((t for t in transforms if t["speed"] == speed), None)
                if not match:
                    continue
                seen_port.add((node_id, port_id))
                rows.append({
                    "system_id": node_id, "leaf_label": label,
                    "rack_id": rack["rack_id"], "rack_label": rack["rack_label"],
                    "if_name": if_name, "port_id": port_id,
                    "transformation_id": match["transformation_id"], "speed": speed,
                })
            else:
                seen_port.add((node_id, port_id))
                rows.append({
                    "system_id": node_id, "leaf_label": label,
                    "rack_id": rack["rack_id"], "rack_label": rack["rack_label"],
                    "if_name": if_name, "port_id": port_id,
                    "speeds": [t["speed"] for t in transforms],
                    "transforms": transforms,
                })
    rows.sort(key=lambda x: (x["rack_label"] or "", x["leaf_label"] or "", natural_interface_key(x["if_name"])))
    return rows


def leaf_redundancy_map(session, blueprint_id):
    """system_id (leaf) -> redundancy_group id, for ESI pair validation."""
    q = {"query": "node('redundancy_group',name='rg').out('composed_of_systems').node('system',name='s')"}
    out = {}
    for it in (session.post(f"/blueprints/{blueprint_id}/qe", q) or {}).get("items") or []:
        sid = (it.get("s") or {}).get("id")
        rg = (it.get("rg") or {}).get("id")
        if sid and rg:
            out[sid] = rg
    return out


def discover_vn_bind_targets(session, blueprint_id):
    targets = []
    seen = set()

    rg_nodes = safe_get(session, f"/blueprints/{blueprint_id}/nodes?node_type=redundancy_group", {})
    for node_id, node in (rg_nodes.get("nodes") or {}).items():
        label = (node or {}).get("label") or node_id
        targets.append({
            "id": node_id,
            "label": label,
            "type": "redundancy_group",
            "display": label,
        })
        seen.add(node_id)

    sys_nodes = safe_get(session, f"/blueprints/{blueprint_id}/nodes?node_type=system", {})
    for node_id, node in (sys_nodes.get("nodes") or {}).items():
        if node_id in seen or (node or {}).get("role") != "leaf":
            continue
        label = (node or {}).get("label") or node_id
        targets.append({
            "id": node_id,
            "label": label,
            "type": "leaf",
            "display": label,
        })

    targets.sort(key=lambda x: (0 if x["type"] == "redundancy_group" else 1, x["label"] or ""))
    return targets


# ─── Blueprint summary (for grid cards) ──────────────────────────────────────
def fetch_pod_summary(pod: dict) -> dict:
    pod_id = pod["id"]
    result = {
        "id": pod_id, "name": pod["name"], "host": pod["host"],
        "source": pod.get("source") or "bootstrap",
        "connected": False, "error": None, "blueprints": [],
        "total_anomalies": 0, "total_critical": 0,
        "total_devices": 0, "total_blueprints": 0,
        "overall_status": "unknown",
    }
    try:
        s = get_session(pod_id)
        if not s.connected:
            result["error"] = s.error
            result["overall_status"] = "offline"
            return result

        result["connected"] = True
        items = s.get("/blueprints").get("items", [])

        blueprints = []
        for bp in items:
            bp_id = bp["id"]
            info = {
                "id": bp_id, "label": bp.get("label") or "Unknown",
                "design": bp.get("design") or "",
                "status": "ok", "anomaly_count": 0,
                "critical_anomalies": 0, "anomaly_by_type": {},
                "device_count": 0, "deploy_modes": {},
            }
            try:
                anomalies = s.get(f"/blueprints/{bp_id}/anomalies").get("items", [])
                info["anomaly_count"] = len(anomalies)
                critical = [a for a in anomalies if a.get("severity") == "critical"]
                info["critical_anomalies"] = len(critical)
                by_type = {}
                for a in anomalies:
                    t = a.get("type") or "other"
                    by_type[t] = by_type.get(t, 0) + 1
                info["anomaly_by_type"] = by_type
                if len(critical) > 0:     info["status"] = "critical"
                elif len(anomalies) > 0:  info["status"] = "warning"
            except Exception:
                pass
            try:
                nodes = s.get(f"/blueprints/{bp_id}/nodes?node_type=system").get("nodes", {})
                info["device_count"] = len(nodes)
                modes = {}
                for node in nodes.values():
                    m = node.get("deploy_mode") or "unknown"
                    modes[m] = modes.get(m, 0) + 1
                info["deploy_modes"] = modes
            except Exception:
                pass
            blueprints.append(info)

        result["blueprints"]       = blueprints
        result["total_blueprints"] = len(blueprints)
        result["total_anomalies"]  = sum(b["anomaly_count"]      for b in blueprints)
        result["total_critical"]   = sum(b["critical_anomalies"] for b in blueprints)
        result["total_devices"]    = sum(b["device_count"]       for b in blueprints)
        if result["total_critical"] > 0:   result["overall_status"] = "critical"
        elif result["total_anomalies"] > 0: result["overall_status"] = "warning"
        else:                               result["overall_status"] = "ok"
    except Exception as e:
        result["error"] = str(e)
        result["overall_status"] = "error"
    return result


# ─── Flask Routes ─────────────────────────────────────────────────────────────

@app.route("/")
def index():
    with pod_lock:
        return render_template("index.html", pods=list(PODS))


def pod_host_exists(host):
    candidate = str(host or "").rstrip("/").removesuffix("/api")
    return any(
        str(pod.get("host", "")).rstrip("/").removesuffix("/api") == candidate
        for pod in PODS
    )


@app.route("/api/pods", methods=["GET", "POST"])
def api_pods():
    if request.method == "POST":
        try:
            candidate = pod_registry.prepare(request.get_json(force=True))
            with pod_lock:
                if pod_host_exists(candidate["host"]):
                    return jsonify(error="This Apstra URL is already registered"), 409
            # Authentication and one read-only discovery call must succeed before
            # storing any user-supplied credential or changing runtime state.
            session = ApstraSession(candidate, verify=APSTRA_VERIFY)
            if not session.connected:
                return jsonify(error="Unable to authenticate to Apstra. Check URL, username, password, and TLS settings."), 422
            session.get("/blueprints")
            with pod_lock:
                if pod_host_exists(candidate["host"]):
                    return jsonify(error="This Apstra URL is already registered"), 409
                pod_registry.persist(candidate)
                session_pool.add_authenticated_session(candidate, session)
            return jsonify(pod=pod_registry.public(candidate), state="connected"), 201
        except PodRegistryError as error:
            return jsonify(error=str(error)), 400
        except Exception:
            return jsonify(error="Unable to authenticate to Apstra. Check URL, username, password, and TLS settings."), 422

    with pod_lock:
        pods = list(PODS)
    results = [None] * len(pods)
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        future_map = {ex.submit(fetch_pod_summary, pod): i for i, pod in enumerate(pods)}
        for future in as_completed(future_map):
            idx = future_map[future]
            try:
                results[idx] = future.result()
            except Exception as e:
                results[idx] = {
                    "id": pods[idx]["id"], "name": pods[idx]["name"],
                    "host": pods[idx]["host"], "connected": False,
                    "source": pods[idx].get("source") or "bootstrap",
                    "error": str(e), "blueprints": [],
                    "overall_status": "error",
                    "total_anomalies": 0, "total_critical": 0,
                    "total_devices": 0, "total_blueprints": 0,
                }
    return jsonify({"pods": results, "timestamp": time.time()})


@app.delete("/api/pods/<pod_id>")
def api_delete_runtime_pod(pod_id):
    """Remove only a UI-managed credential record; Apstra is never modified."""
    with pod_lock:
        runtime_pod = pod_registry.get(pod_id)
        if not runtime_pod:
            return jsonify(error="Only clusters added from this UI can be removed"), 404
        if not pod_registry.remove(pod_id):
            return jsonify(error="Cluster was already removed"), 404
        session_pool.remove_session(pod_id)
    return jsonify(deleted=pod_registry.public(runtime_pod))


@app.route("/api/db-backups")
def api_db_backups():
    try:
        jobs = backup_service.recent_backup_jobs()
        schedules = []
        for sched in read_backup_schedules():
            safe = dict(sched)
            if safe.get("password"):
                safe["password"] = "********"
            schedules.append(safe)
        return jsonify({
            "backup_dir": str(BACKUP_DIR),
            "backups": list_local_backups(),
            "jobs": jobs,
            "schedules": schedules,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/db-backups/backup", methods=["POST"])
def api_db_backup_run():
    try:
        data = request.get_json(silent=True) or {}
        job = new_backup_job(
            "backup",
            run_apstra_db_backup,
            (data.get("host") or "").strip(),
            (data.get("username") or "").strip(),
            data.get("password") or "",
            int(data.get("port") or 22),
            "manual",
        )
        return jsonify({"job": job})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/db-backups/restore", methods=["POST"])
def api_db_backup_restore():
    try:
        data = request.get_json(silent=True) or {}
        if (data.get("confirm") or "").strip() != "RESTORE":
            return jsonify({"error": "Type RESTORE to confirm database restore"}), 400
        job = new_backup_job(
            "restore",
            run_apstra_db_restore,
            (data.get("host") or "").strip(),
            (data.get("username") or "").strip(),
            data.get("password") or "",
            data.get("backup_file") or "",
            int(data.get("port") or 22),
        )
        return jsonify({"job": job})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/db-backups/schedules", methods=["POST"])
def api_db_backup_schedule_save():
    try:
        data = request.get_json(silent=True) or {}
        action = (data.get("action") or "upsert").strip().lower()
        schedules = read_backup_schedules()
        if action == "delete":
            sid = data.get("id")
            schedules = [s for s in schedules if s.get("id") != sid]
            write_backup_schedules(schedules)
            return jsonify({"schedules": schedules})

        interval = max(int(data.get("interval_minutes") or 60), 1)
        sid = data.get("id") or f"schedule-{int(time.time())}"
        existing = next((s for s in schedules if s.get("id") == sid), None)
        sched = {
            "id": sid,
            "enabled": bool(data.get("enabled", True)),
            "host": (data.get("host") or "").strip(),
            "port": int(data.get("port") or 22),
            "username": (data.get("username") or "").strip(),
            "interval_minutes": interval,
            "created_at": (existing or {}).get("created_at") or utc_now_iso(),
            "updated_at": utc_now_iso(),
            "next_run_epoch": time.time() + interval * 60,
            "running": False,
        }
        sched["next_run_at"] = datetime.fromtimestamp(
            sched["next_run_epoch"], timezone.utc
        ).isoformat(timespec="seconds").replace("+00:00", "Z")
        if not sched["host"] or not sched["username"]:
            return jsonify({"error": "host, username, and interval are required for a schedule"}), 400
        if not os.environ.get("BACKUP_SSH_PASSWORD"):
            return jsonify({"error": "Set BACKUP_SSH_PASSWORD before saving scheduled backups"}), 400
        schedules = [s for s in schedules if s.get("id") != sid]
        schedules.append(sched)
        write_backup_schedules(schedules)
        return jsonify({"schedules": schedules})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Routing Zones ─────────────────────────────────────────────────────────────
@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/routing-zones", methods=["GET", "POST"])
def api_routing_zones(pod_id, blueprint_id):
    try:
        s = get_session(pod_id)
        if request.method == "POST":
            data = request.get_json(silent=True) or {}
            label = (data.get("label") or "").strip()
            if not label:
                raise ValueError("Routing Zone label is required")
            body = {
                "label": label,
                "vrf_name": (data.get("vrf_name") or label)[:15],
                "sz_type": data.get("sz_type") or "evpn",
            }
            vni_id = as_int(data.get("vni_id"))
            vlan_id = as_int(data.get("vlan_id"))
            if vni_id is not None:
                body["vni_id"] = vni_id
            if vlan_id is not None:
                body["vlan_id"] = vlan_id
            import_rts = split_list(data.get("import_RTs") or data.get("import_rt"))
            export_rts = split_list(data.get("export_RTs") or data.get("export_rt"))
            if import_rts or export_rts:
                body["rt_policy"] = {
                    "import_RTs": import_rts or None,
                    "export_RTs": export_rts or None,
                }
            created = s.post(f"/blueprints/{blueprint_id}/security-zones", body)
            pool_id = (data.get("leaf_loopback_pool_id") or "").strip()
            assignment = None
            security_zone_id = created.get("id")
            if pool_id and security_zone_id:
                assignment = assign_resource_group(
                    s,
                    blueprint_id,
                    "ip",
                    leaf_loopback_group_name(security_zone_id),
                    [pool_id],
                )
            return jsonify({"created": created, "payload": body, "leaf_loopback_assignment": assignment})

        sz_raw = s.get(f"/blueprints/{blueprint_id}/security-zones").get("items", {})

        # Build VN count per SZ
        vn_raw   = safe_get(s, f"/blueprints/{blueprint_id}/virtual-networks", {})
        vn_by_sz = {}
        for vn in (vn_raw.get("virtual_networks") or {}).values():
            sz_id = (vn or {}).get("security_zone_id", "")
            if sz_id:
                vn_by_sz[sz_id] = vn_by_sz.get(sz_id, 0) + 1

        result = []
        for sz_id, sz in sz_raw.items():
            result.append({
                "id":       sz_id,
                "label":    sz.get("label", "Unknown"),
                "vrf_name": sz.get("vrf_name", ""),
                "vrf_description": sz.get("vrf_description") or "",
                "sz_type":  sz.get("sz_type", ""),
                "vni_id":   sz.get("vni_id", ""),
                "vlan_id":  sz.get("vlan_id", ""),
                "addressing_support": sz.get("addressing_support") or "ipv4",
                "disable_ipv4": bool(sz.get("disable_ipv4")),
                "vtep_addressing": sz.get("vtep_addressing") or "",
                "routing_policy_id": sz.get("routing_policy_id") or "",
                "vn_count": vn_by_sz.get(sz_id, 0),
                "import_rt": (sz.get("rt_policy") or {}).get("import_RTs", []) or [],
                "export_rt": (sz.get("rt_policy") or {}).get("export_RTs", []) or [],
            })
        result.sort(key=lambda x: x["label"] or "")
        return jsonify({"routing_zones": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/ip-pools")
def api_ip_pools(pod_id, blueprint_id):
    try:
        s = get_session(pod_id)
        pools = []
        for pool in s.get("/resources/ip-pools").get("items", []):
            subnets = pool.get("subnets") or []
            pools.append({
                "id": pool.get("id") or "",
                "label": pool.get("display_name") or pool.get("id") or "Unnamed",
                "status": pool.get("status") or "",
                "subnets": [subnet.get("network") for subnet in subnets if subnet.get("network")],
                "total": pool.get("total") or "",
                "used": pool.get("used") or "",
                "used_percentage": pool.get("used_percentage") or 0,
            })
        pools.sort(key=lambda x: (0 if "leaf" in (x["label"] or "").lower() else 1, x["label"] or ""))
        return jsonify({"ip_pools": pools})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/routing-zones/<security_zone_id>/leaf-loopback-pool", methods=["PUT"])
def api_routing_zone_leaf_loopback_pool(pod_id, blueprint_id, security_zone_id):
    try:
        s = get_session(pod_id)
        data = request.get_json(silent=True) or {}
        pool_id = (data.get("pool_id") or "").strip()
        result = assign_resource_group(
            s,
            blueprint_id,
            "ip",
            leaf_loopback_group_name(security_zone_id),
            [pool_id],
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/routing-zones/<security_zone_id>", methods=["PATCH", "DELETE"])
def api_routing_zone_detail(pod_id, blueprint_id, security_zone_id):
    try:
        s = get_session(pod_id)
        if request.method == "PATCH":
            data = request.get_json(silent=True) or {}
            body = {}
            if "label" in data:
                label = (data.get("label") or "").strip()
                if not label:
                    raise ValueError("Routing Zone label is required")
                body["label"] = label
            if "vrf_name" in data:
                vrf_name = (data.get("vrf_name") or "").strip()
                if not vrf_name:
                    raise ValueError("VRF name is required")
                body["vrf_name"] = vrf_name[:15]
            if "vrf_description" in data:
                body["vrf_description"] = (data.get("vrf_description") or "").strip() or None
            if "vni_id" in data:
                body["vni_id"] = as_int(data.get("vni_id"))
            if "vlan_id" in data:
                body["vlan_id"] = as_int(data.get("vlan_id"))
            if "addressing_support" in data:
                addressing = (data.get("addressing_support") or "ipv4").strip()
                if addressing not in ("ipv4", "ipv6", "ipv4_ipv6"):
                    raise ValueError("addressing_support must be ipv4, ipv6, or ipv4_ipv6")
                body["addressing_support"] = addressing
                body["disable_ipv4"] = addressing == "ipv6"
            if "vtep_addressing" in data:
                body["vtep_addressing"] = (data.get("vtep_addressing") or "").strip() or None
            import_rts = split_list(data.get("import_RTs") or data.get("import_rt"))
            export_rts = split_list(data.get("export_RTs") or data.get("export_rt"))
            if "import_RTs" in data or "import_rt" in data or "export_RTs" in data or "export_rt" in data:
                body["rt_policy"] = {
                    "import_RTs": import_rts or None,
                    "export_RTs": export_rts or None,
                }
            if not body:
                raise ValueError("No Routing Zone fields to update")
            updated = s.patch(f"/blueprints/{blueprint_id}/security-zones/{security_zone_id}", body)
            read_back = s.get(f"/blueprints/{blueprint_id}/security-zones/{security_zone_id}")
            return jsonify({"updated": updated, "payload": body, "read_back": read_back})

        # Guard: never allow deleting the default fabric routing zone (sz_type == "l3_fabric").
        sz_raw = s.get(f"/blueprints/{blueprint_id}/security-zones").get("items", {})
        target = (sz_raw or {}).get(security_zone_id) or {}
        if (target.get("sz_type") or "") == "l3_fabric":
            raise ValueError("Refusing to delete the default fabric routing zone (l3_fabric)")
        body = {"security_zone_ids": [security_zone_id]}
        deleted = s.post(f"/blueprints/{blueprint_id}/delete-security-zones", body)
        return jsonify({"deleted": deleted, "payload": body})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Virtual Networks ──────────────────────────────────────────────────────────
@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/virtual-networks", methods=["GET", "POST"])
def api_virtual_networks(pod_id, blueprint_id):
    try:
        s = get_session(pod_id)
        if request.method == "POST":
            data = request.get_json(silent=True) or {}
            label = (data.get("label") or "").strip()
            security_zone_id = (data.get("security_zone_id") or "").strip()
            if not label:
                raise ValueError("Virtual Network label is required")
            if not security_zone_id:
                raise ValueError("Routing Zone is required")

            ipv4_subnet = (data.get("ipv4_subnet") or "").strip() or None
            # Form sends virtual_gateway_ipv4 (+ _enabled checkbox); accept ipv4_gateway too.
            ipv4_gateway = (data.get("virtual_gateway_ipv4") or data.get("ipv4_gateway") or "").strip() or None
            vgw_enabled = data.get("virtual_gateway_ipv4_enabled")
            if vgw_enabled is None:
                vgw_enabled = bool(ipv4_gateway)   # legacy callers without the checkbox
            body = {
                "label": label,
                "security_zone_id": security_zone_id,
                "vn_type": data.get("vn_type") or "vxlan",
                "vn_id": str(data.get("vn_id") or data.get("vni_id") or "").strip() or None,
                "ipv4_enabled": bool(data.get("ipv4_enabled")) if "ipv4_enabled" in data else bool(ipv4_subnet),
                "ipv4_subnet": ipv4_subnet,
                "virtual_gateway_ipv4_enabled": bool(vgw_enabled),
                "virtual_gateway_ipv4": ipv4_gateway,
                "bound_to": None,
                "create_policy_tagged": bool(data.get("create_policy_tagged")),
                "create_policy_untagged": bool(data.get("create_policy_untagged")),
            }
            # Multi-leaf bind: accept system_ids[] (preferred) or legacy single system_id.
            vlan_id = as_int(data.get("vlan_id"))
            system_ids = split_list(data.get("system_ids"))
            if not system_ids:
                single = (data.get("system_id") or "").strip()
                if single:
                    system_ids = [single]
            if system_ids and vlan_id is not None:
                body["bound_to"] = [
                    {"system_id": leaf_id, "vlan_id": vlan_id}
                    for leaf_id in system_ids
                ]
            created = s.post(f"/blueprints/{blueprint_id}/virtual-networks", body)
            return jsonify({"created": created, "payload": body})

        sz_raw   = s.get(f"/blueprints/{blueprint_id}/security-zones").get("items", {})
        sz_lookup = {sid: (sz or {}).get("label") or "?" for sid, sz in sz_raw.items()}

        vn_raw  = s.get(f"/blueprints/{blueprint_id}/virtual-networks").get("virtual_networks", {})

        # Build node label lookup for bound_to display
        nodes_raw = safe_get(s, f"/blueprints/{blueprint_id}/nodes?node_type=system", {})
        node_labels = {nid: (n or {}).get("label") or nid for nid, n in nodes_raw.get("nodes", {}).items()}
        rg_raw = safe_get(s, f"/blueprints/{blueprint_id}/nodes?node_type=redundancy_group", {})
        node_labels.update({
            nid: (n or {}).get("label") or nid
            for nid, n in (rg_raw.get("nodes") or {}).items()
        })

        result = []
        for vn_id, vn in vn_raw.items():
            sz_id = vn.get("security_zone_id", "")
            bound = []
            for b in vn.get("bound_to", []):
                sys_id = b.get("system_id", "")
                bound.append(node_labels.get(sys_id, sys_id))
            result.append({
                "id":             vn_id,
                "label":          vn.get("label", "Unknown"),
                "description":    vn.get("description") or "",
                "vn_type":        vn.get("vn_type", ""),
                "vni_id":         vn.get("vn_id", ""),
                "reserved_vlan_id": vn.get("reserved_vlan_id", ""),
                "security_zone":  sz_lookup.get(sz_id, "Unknown"),
                "security_zone_id": sz_id,
                "ipv4_enabled":   vn.get("ipv4_enabled", False),
                "ipv4_subnet":    vn.get("ipv4_subnet", ""),
                "ipv4_gateway":   vn.get("ipv4_gateway") or vn.get("virtual_gateway_ipv4") or "",
                "virtual_gateway_ipv4": vn.get("virtual_gateway_ipv4") or "",
                "virtual_gateway_ipv4_enabled": bool(vn.get("virtual_gateway_ipv4_enabled")),
                "ipv6_enabled":   vn.get("ipv6_enabled", False),
                "ipv6_subnet":    vn.get("ipv6_subnet", ""),
                "virtual_gateway_ipv6": vn.get("virtual_gateway_ipv6") or "",
                "virtual_gateway_ipv6_enabled": bool(vn.get("virtual_gateway_ipv6_enabled")),
                "virtual_mac":    vn.get("virtual_mac") or "",
                "dhcp_service":   vn.get("dhcp_service") or "dhcpServiceDisabled",
                "l3_mtu":         vn.get("l3_mtu", ""),
                "import_rt":      (vn.get("rt_policy") or {}).get("import_RTs", []) or [],
                "export_rt":      (vn.get("rt_policy") or {}).get("export_RTs", []) or [],
                "bound_systems":  [
                    {
                        "system_id": b.get("system_id", ""),
                        "label": node_labels.get(b.get("system_id", ""), b.get("system_id", "")),
                        "vlan_id": b.get("vlan_id"),
                        "access_switch_node_ids": b.get("access_switch_node_ids") or [],
                    }
                    for b in vn.get("bound_to", [])
                ],
                "bound_to":       bound,
            })
        result.sort(key=lambda x: (x["security_zone"] or "", x["label"] or ""))
        return jsonify({"virtual_networks": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/virtual-networks/<virtual_network_id>", methods=["PATCH", "DELETE"])
def api_virtual_network_detail(pod_id, blueprint_id, virtual_network_id):
    try:
        s = get_session(pod_id)
        if request.method == "PATCH":
            data = request.get_json(silent=True) or {}
            body = {}
            if "label" in data:
                label = (data.get("label") or "").strip()
                if not label:
                    raise ValueError("Virtual Network label is required")
                body["label"] = label
            if "description" in data:
                body["description"] = (data.get("description") or "").strip() or None
            if "security_zone_id" in data:
                security_zone_id = (data.get("security_zone_id") or "").strip()
                if not security_zone_id:
                    raise ValueError("Routing Zone is required")
                body["security_zone_id"] = security_zone_id
            if "vn_id" in data or "vni_id" in data:
                body["vn_id"] = str(data.get("vn_id") or data.get("vni_id") or "").strip() or None
            if "reserved_vlan_id" in data:
                body["reserved_vlan_id"] = as_int(data.get("reserved_vlan_id"))
            if "ipv4_enabled" in data:
                body["ipv4_enabled"] = bool(data.get("ipv4_enabled"))
            if "ipv4_subnet" in data:
                body["ipv4_subnet"] = (data.get("ipv4_subnet") or "").strip() or None
            if "virtual_gateway_ipv4_enabled" in data:
                body["virtual_gateway_ipv4_enabled"] = bool(data.get("virtual_gateway_ipv4_enabled"))
            if "virtual_gateway_ipv4" in data or "ipv4_gateway" in data:
                body["virtual_gateway_ipv4"] = (data.get("virtual_gateway_ipv4") or data.get("ipv4_gateway") or "").strip() or None
            if "ipv6_enabled" in data:
                body["ipv6_enabled"] = bool(data.get("ipv6_enabled"))
            if "ipv6_subnet" in data:
                body["ipv6_subnet"] = (data.get("ipv6_subnet") or "").strip() or None
            if "virtual_gateway_ipv6_enabled" in data:
                body["virtual_gateway_ipv6_enabled"] = bool(data.get("virtual_gateway_ipv6_enabled"))
            if "virtual_gateway_ipv6" in data:
                body["virtual_gateway_ipv6"] = (data.get("virtual_gateway_ipv6") or "").strip() or None
            if "virtual_mac" in data:
                body["virtual_mac"] = (data.get("virtual_mac") or "").strip() or None
            if "dhcp_service" in data:
                dhcp_service = data.get("dhcp_service") or "dhcpServiceDisabled"
                if dhcp_service not in ("dhcpServiceDisabled", "dhcpServiceEnabled"):
                    raise ValueError("dhcp_service must be dhcpServiceDisabled or dhcpServiceEnabled")
                body["dhcp_service"] = dhcp_service
            if "l3_mtu" in data:
                body["l3_mtu"] = as_int(data.get("l3_mtu"))
            import_rts = split_list(data.get("import_RTs") or data.get("import_rt"))
            export_rts = split_list(data.get("export_RTs") or data.get("export_rt"))
            if "import_RTs" in data or "import_rt" in data or "export_RTs" in data or "export_rt" in data:
                body["rt_policy"] = {
                    "import_RTs": import_rts or None,
                    "export_RTs": export_rts or None,
                }
            if "system_ids" in data or "bound_to" in data:
                vlan_id = as_int(data.get("vlan_id"))
                system_ids = split_list(data.get("system_ids"))
                if not system_ids and isinstance(data.get("bound_to"), list):
                    system_ids = [
                        str(item.get("system_id") or "").strip()
                        for item in data.get("bound_to")
                        if isinstance(item, dict) and str(item.get("system_id") or "").strip()
                    ]
                body["bound_to"] = [
                    {"system_id": system_id, "vlan_id": vlan_id}
                    for system_id in system_ids
                ] or None
            if not body:
                raise ValueError("No Virtual Network fields to update")
            updated = s.patch(f"/blueprints/{blueprint_id}/virtual-networks/{virtual_network_id}", body)
            read_back = s.get(f"/blueprints/{blueprint_id}/virtual-networks/{virtual_network_id}")
            return jsonify({"updated": updated, "payload": body, "read_back": read_back})

        body = {"virtual_network_ids": [virtual_network_id]}
        deleted = s.post(f"/blueprints/{blueprint_id}/delete-virtual-networks", body)
        return jsonify({"deleted": deleted, "payload": body})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/vn-bind-targets")
def api_vn_bind_targets(pod_id, blueprint_id):
    try:
        s = get_session(pod_id)
        return jsonify({"targets": discover_vn_bind_targets(s, blueprint_id)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Connectivity Templates (CTs) ─────────────────────────────────────────────
@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/connectivity-templates")
def api_connectivity_templates(pod_id, blueprint_id):
    try:
        s = get_session(pod_id)
        raw = s.get(f"/blueprints/{blueprint_id}/endpoint-policies")
        result = []
        for ct in raw.get("endpoint_policies", []) or []:
            if not ct.get("visible", False):
                continue  # skip internal pipeline primitives, show only user-visible CTs
            result.append({
                "id":               ct.get("id") or "",
                "label":            ct.get("label") or "Unnamed",
                "description":      ct.get("description") or "",
                "policy_type_name": ct.get("policy_type_name") or "",
                "status":           ct.get("status") or "",
                "app_points_count": ct.get("app_points_count") or 0,
                "tags":             ct.get("tags") or [],
            })
        result.sort(key=lambda x: x["label"] or "")
        return jsonify({"connectivity_templates": result, "total": len(result)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


def _walk_ct_app_points(node, policy_id, leaf_label, out):
    """Recursively flatten the CT application-point tree into interface rows.
    Tree: pod → rack → leaf → interface; each interface carries
    policies:[{policy, state:"used"/"unused"}] telling current assignment."""
    if not isinstance(node, dict):
        return
    node_type = node.get("type") or ""
    if node_type == "leaf":
        leaf_label = node.get("label") or leaf_label
    if node_type == "interface":
        # state is e.g. "used-directly" / "used-via-tag" when assigned, "unused" otherwise.
        used = any(
            (p or {}).get("policy") == policy_id and str((p or {}).get("state") or "").startswith("used")
            for p in (node.get("policies") or [])
        )
        out.append({
            "interface_id": node.get("id") or "",
            "if_name":      node.get("label") or node.get("id") or "",
            "leaf_label":   leaf_label or "",
            "used":         used,
        })
    for child in node.get("children") or []:
        _walk_ct_app_points(child, policy_id, leaf_label, out)


def delete_connectivity_template(s, blueprint_id, policy_id):
    """Unassign and stage-delete one visible top-level connectivity template."""
    raw = s.get(
        f"/blueprints/{blueprint_id}/endpoint-policies/{policy_id}/application-points"
    )
    points = []
    _walk_ct_app_points(raw.get("application_points") or {}, policy_id, "", points)
    assigned = [point for point in points if point["used"]]
    if assigned:
        body = {
            "application_points": [
                {
                    "id": point["interface_id"],
                    "policies": [{"policy": policy_id, "used": False}],
                }
                for point in assigned
            ]
        }
        s.patch(f"/blueprints/{blueprint_id}/obj-policy-batch-apply", body)
    return s.post(
        f"/blueprints/{blueprint_id}/obj-policy-batch-delete",
        {"policy_ids": [policy_id]},
    )


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/connectivity-templates/<policy_id>/application-points")
def api_ct_application_points(pod_id, blueprint_id, policy_id):
    try:
        s = get_session(pod_id)
        raw = s.get(f"/blueprints/{blueprint_id}/endpoint-policies/{policy_id}/application-points")
        result = []
        _walk_ct_app_points(raw.get("application_points") or {}, policy_id, "", result)
        result.sort(key=lambda x: (x["leaf_label"] or "", x["if_name"] or ""))
        return jsonify({"application_points": result, "policy_id": policy_id})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/connectivity-templates/<policy_id>/assign", methods=["PATCH"])
def api_ct_assign(pod_id, blueprint_id, policy_id):
    try:
        s = get_session(pod_id)
        data = request.get_json(silent=True) or {}
        application_points = []
        for a in data.get("assignments") or []:
            iface_id = (a.get("interface_id") or "").strip()
            if not iface_id:
                continue
            application_points.append({
                "id": iface_id,
                "policies": [{"policy": policy_id, "used": bool(a.get("used"))}],
            })
        if not application_points:
            raise ValueError("No interfaces selected for assignment")
        body = {"application_points": application_points}
        updated = s.patch(f"/blueprints/{blueprint_id}/obj-policy-batch-apply", body)
        return jsonify({"updated": updated, "payload": body})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/connectivity-templates/delete", methods=["POST"])
def api_ct_bulk_delete(pod_id, blueprint_id):
    """Delete multiple connectivity templates (checkbox UI). Stages only; per-id report."""
    try:
        s = get_session(pod_id)
        data = request.get_json(silent=True) or {}
        ids = [str(p).strip() for p in (data.get("policy_ids") or []) if str(p).strip()]
        if not ids:
            raise ValueError("No connectivity templates selected")
        results = []
        for pid in ids:
            try:
                delete_connectivity_template(s, blueprint_id, pid)
                results.append({"id": pid, "status": "ok"})
            except Exception as e:
                if "404" in str(e) or "does not exist" in str(e):
                    results.append({"id": pid, "status": "ok"})
                else:
                    results.append(
                        {"id": pid, "status": "error", "message": str(e)}
                    )
        ok = sum(1 for r in results if r["status"] == "ok")
        return jsonify({"results": results, "ok": ok, "errors": len(results) - ok})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Bulk CSV import (Routing Zones / Virtual Networks / CT assignment) ────────
import csv as _csv
import io as _io

# Canonical row types and the order they must be applied in (dependency order:
# VN needs an RZ to exist; CT assign needs the VN-generated CT to exist).
_BULK_TYPE_ALIASES = {
    "routing_zone": "routing_zone", "routingzone": "routing_zone",
    "rz": "routing_zone", "vrf": "routing_zone", "security_zone": "routing_zone",
    "virtual_network": "virtual_network", "virtualnetwork": "virtual_network",
    "vn": "virtual_network", "vlan": "virtual_network",
    "ct_assign": "ct_assign", "ct_assignment": "ct_assign", "ct": "ct_assign",
    "connectivity_template": "ct_assign", "assign_ct": "ct_assign",
    "add_port": "add_port", "addport": "add_port", "generic_system": "add_port",
    "server": "add_port", "port": "add_port",
    "single": "add_port", "single_homed": "add_port", "singlehomed": "add_port",
    "lag": "add_port", "esi": "add_port",
    "interface_state": "interface_state", "interfacestate": "interface_state",
    "port_state": "interface_state", "set_state": "interface_state", "op_state": "interface_state",
    "set_down": "interface_state", "setdown": "interface_state",
    "set_up": "interface_state", "setup": "interface_state",
    "ct_delete": "ct_delete", "ctdelete": "ct_delete", "delete_ct": "ct_delete", "remove_ct": "ct_delete",
    "routing_zone_delete": "routing_zone_delete", "delete_routing_zone": "routing_zone_delete",
    "rz_delete": "routing_zone_delete", "delete_rz": "routing_zone_delete",
    "virtual_network_delete": "virtual_network_delete", "delete_virtual_network": "virtual_network_delete",
    "vn_delete": "virtual_network_delete", "delete_vn": "virtual_network_delete",
}
_BULK_ORDER = {"routing_zone": 0, "virtual_network": 1, "ct_assign": 2, "add_port": 3,
               "interface_state": 4, "ct_delete": 5, "virtual_network_delete": 6,
               "routing_zone_delete": 7}


def _truthy(value):
    return str(value or "").strip().lower() in ("1", "true", "yes", "y", "x", "on", "tagged")


def _bulk_type(row):
    raw = (row.get("type") or "").strip().lower().replace("-", "_").replace(" ", "_")
    return _BULK_TYPE_ALIASES.get(raw, raw)


def _bulk_action(row):
    raw = (row.get("action") or "").strip().lower().replace("-", "_").replace(" ", "_")
    if raw in ("", "upsert", "add", "create", "modify", "update"):
        return "upsert"
    if raw in ("delete", "remove"):
        return "delete"
    raise ValueError("action must be 'upsert' or 'delete'")


def _split_multi(value):
    """Split a multi-value CSV cell. Cells can't contain the CSV comma, so the
    separator is ';' (also tolerate commas/newlines if the cell was quoted)."""
    if not value:
        return []
    return [v.strip() for v in re.split(r"[;,\n]", str(value)) if v.strip()]


def _resolve_pool_id(s, name_or_id):
    name = (name_or_id or "").strip()
    for pool in s.get("/resources/ip-pools").get("items", []):
        if pool.get("id") == name or (pool.get("display_name") or "") == name:
            return pool.get("id")
    raise ValueError(f"IP pool '{name}' not found")


def _sz_label_map(s, blueprint_id):
    raw = s.get(f"/blueprints/{blueprint_id}/security-zones").get("items", {})
    return {(v or {}).get("label"): k for k, v in raw.items() if (v or {}).get("label")}


def _leaf_node_map(s, blueprint_id):
    nodes = safe_get(s, f"/blueprints/{blueprint_id}/nodes?node_type=system", {}).get("nodes", {})
    out = {}
    for nid, n in nodes.items():
        label = (n or {}).get("label")
        if label:
            out[label] = nid
    return out


def _ct_label_map(s, blueprint_id):
    raw = s.get(f"/blueprints/{blueprint_id}/endpoint-policies")
    out = {}
    for p in (raw.get("endpoint_policies") or []):
        if p.get("visible") and p.get("label"):
            out[p["label"]] = p.get("id")
    return out


def _bulk_create_rz(s, blueprint_id, row, created_rz=None, existing=None):
    label = (row.get("label") or "").strip()
    if not label:
        raise ValueError("label is required")
    # Upsert: if it already exists, PATCH only the non-empty cells (blank = leave as-is).
    if existing and label in existing:
        sz_id = existing[label]
        patch = {}
        if (row.get("vrf_name") or "").strip():
            patch["vrf_name"] = (row.get("vrf_name") or "").strip()[:15]
        if str(row.get("vni_id") or "").strip():
            patch["vni_id"] = as_int(row.get("vni_id"))
        if str(row.get("vlan_id") or "").strip():
            patch["vlan_id"] = as_int(row.get("vlan_id"))
        imp = _split_multi(row.get("import_rts") or row.get("import_rt"))
        exp = _split_multi(row.get("export_rts") or row.get("export_rt"))
        if imp or exp:
            patch["rt_policy"] = {"import_RTs": imp or None, "export_RTs": exp or None}
        if not patch:
            return f"routing zone '{label}' exists, no editable fields given — unchanged"
        s.patch(f"/blueprints/{blueprint_id}/security-zones/{sz_id}", patch)
        return f"updated routing zone '{label}' ({', '.join(patch)})"
    body = {
        "label": label,
        "vrf_name": (row.get("vrf_name") or label)[:15],
        "sz_type": (row.get("sz_type") or "evpn").strip(),
    }
    vni_id = as_int(row.get("vni_id"))
    vlan_id = as_int(row.get("vlan_id"))
    if vni_id is not None:
        body["vni_id"] = vni_id
    if vlan_id is not None:
        body["vlan_id"] = vlan_id
    import_rts = _split_multi(row.get("import_rts") or row.get("import_rt"))
    export_rts = _split_multi(row.get("export_rts") or row.get("export_rt"))
    if import_rts or export_rts:
        body["rt_policy"] = {"import_RTs": import_rts or None, "export_RTs": export_rts or None}
    created = s.post(f"/blueprints/{blueprint_id}/security-zones", body)
    sz_id = created.get("id")
    # Apstra's security-zones GET is eventually consistent after a create; remember the
    # id here so VN rows in the same import can resolve this RZ without racing the read.
    if created_rz is not None and sz_id:
        created_rz[label] = sz_id
    pool = (row.get("leaf_loopback_pool") or row.get("leaf_loopback_pool_id") or "").strip()
    if pool and sz_id:
        assign_resource_group(s, blueprint_id, "ip", leaf_loopback_group_name(sz_id), [_resolve_pool_id(s, pool)])
    return f"created routing zone '{label}'"


def _bulk_create_vn(s, blueprint_id, row, sz_map, node_map, existing=None):
    label = (row.get("label") or "").strip()
    if not label:
        raise ValueError("label is required")
    leafs = _split_multi(row.get("leafs") or row.get("leaf"))
    vlan_id = as_int(row.get("vlan_id"))
    if leafs and vlan_id is None:
        raise ValueError(
            "vlan_id is required when leafs are provided; Apstra drops "
            "subnet/gateway fields from an unbound Virtual Network"
        )
    # Upsert: if it already exists, PATCH only the non-empty cells (blank = leave as-is).
    if existing and label in existing:
        vn_id = existing[label]
        patch = {}
        if str(row.get("vni_id") or row.get("vn_id") or "").strip():
            patch["vn_id"] = str(row.get("vni_id") or row.get("vn_id")).strip()
        rz_name = (row.get("routing_zone") or row.get("security_zone") or "").strip()
        if rz_name:
            sid = sz_map.get(rz_name)
            if not sid:
                raise ValueError(f"routing zone '{rz_name}' not found")
            patch["security_zone_id"] = sid
        if (row.get("ipv4_subnet") or "").strip():
            patch["ipv4_enabled"] = True
            patch["ipv4_subnet"] = (row.get("ipv4_subnet") or "").strip()
        if (row.get("ipv4_gateway") or "").strip():
            patch["virtual_gateway_ipv4_enabled"] = True
            patch["virtual_gateway_ipv4"] = (row.get("ipv4_gateway") or "").strip()
        if leafs and vlan_id is not None:
            sysids = []
            for ln in leafs:
                nid = node_map.get(ln)
                if not nid:
                    raise ValueError(f"bind target '{ln}' not found (use a leaf or redundancy-group name)")
                sysids.append(nid)
            patch["bound_to"] = [{"system_id": n, "vlan_id": vlan_id} for n in sysids]
        if not patch:
            return f"virtual network '{label}' exists, no editable fields given — unchanged"
        s.patch(f"/blueprints/{blueprint_id}/virtual-networks/{vn_id}", patch)
        return f"updated virtual network '{label}' ({', '.join(patch)})"
    rz_name = (row.get("routing_zone") or row.get("security_zone") or "").strip()
    if not rz_name:
        raise ValueError("routing_zone is required")
    sz_id = sz_map.get(rz_name)
    if not sz_id:
        raise ValueError(f"routing zone '{rz_name}' not found")
    ipv4_subnet = (row.get("ipv4_subnet") or "").strip() or None
    ipv4_gateway = (row.get("ipv4_gateway") or "").strip() or None
    body = {
        "label": label,
        "security_zone_id": sz_id,
        "vn_type": (row.get("vn_type") or "vxlan").strip(),
        "vn_id": str(row.get("vni_id") or row.get("vn_id") or "").strip() or None,
        "ipv4_enabled": bool(ipv4_subnet),
        "ipv4_subnet": ipv4_subnet,
        "virtual_gateway_ipv4_enabled": bool(ipv4_gateway),
        "virtual_gateway_ipv4": ipv4_gateway,
        "bound_to": None,
        "create_policy_tagged": _truthy(row.get("create_ct_tagged")),
        "create_policy_untagged": _truthy(row.get("create_ct_untagged")),
    }
    system_ids = []
    for ln in leafs:
        nid = node_map.get(ln)
        if not nid:
            raise ValueError(f"bind target '{ln}' not found (use a leaf or redundancy-group name)")
        system_ids.append(nid)
    if system_ids and vlan_id is not None:
        body["bound_to"] = [{"system_id": nid, "vlan_id": vlan_id} for nid in system_ids]
    if (ipv4_subnet or ipv4_gateway) and not body["bound_to"]:
        raise ValueError(
            "leafs and vlan_id are required when ipv4_subnet or ipv4_gateway "
            "is provided; Apstra stores these fields on bound VN instances"
        )
    s.post(f"/blueprints/{blueprint_id}/virtual-networks", body)
    bound = f" bound to {len(system_ids)} leaf(s) on vlan {vlan_id}" if system_ids and vlan_id is not None else ""
    return f"created virtual network '{label}'{bound}"


def _bulk_assign_ct(s, blueprint_id, row, ct_map, app_point_cache):
    ct_name = (row.get("ct_label") or row.get("connectivity_template") or "").strip()
    vn_name = (row.get("vn_label") or "").strip()
    if not ct_name and vn_name:
        ct_name = f"Tagged VxLAN '{vn_name}'"
    if not ct_name:
        raise ValueError("ct_label (or vn_label) is required")
    policy_id = ct_map.get(ct_name)
    if not policy_id:
        raise ValueError(f"connectivity template '{ct_name}' not found")
    leaf = (row.get("leaf") or "").strip()
    iface = (row.get("interface") or row.get("if_name") or "").strip()
    if not iface:
        raise ValueError("interface is required")
    used = True if str(row.get("used") or "").strip() == "" else _truthy(row.get("used"))
    if policy_id not in app_point_cache:
        raw = s.get(f"/blueprints/{blueprint_id}/endpoint-policies/{policy_id}/application-points")
        points = []
        _walk_ct_app_points(raw.get("application_points") or {}, policy_id, "", points)
        app_point_cache[policy_id] = points
    candidates = []
    for p in app_point_cache[policy_id]:
        name = p["if_name"] or ""
        head = name.split("->")[0].strip()
        if head == iface or name == iface:
            candidates.append(p)
    if leaf:
        leaf_candidates = [
            p for p in candidates if (p["leaf_label"] or "") == leaf
        ]
        if leaf_candidates:
            candidates = leaf_candidates
    if len(candidates) > 1:
        raise ValueError(
            f"interface '{iface}' matches multiple application points; "
            "specify leaf to disambiguate"
        )
    if not candidates:
        location = f" on leaf '{leaf}'" if leaf else ""
        raise ValueError(
            f"interface '{iface}'{location} not assignable for CT '{ct_name}'"
        )
    iface_id = candidates[0]["interface_id"]
    resolved_leaf = candidates[0]["leaf_label"] or leaf or "ESI aggregate"
    body = {"application_points": [{"id": iface_id, "policies": [{"policy": policy_id, "used": used}]}]}
    s.patch(f"/blueprints/{blueprint_id}/obj-policy-batch-apply", body)
    return f"{'assigned' if used else 'unassigned'} {resolved_leaf} {iface} {'to' if used else 'from'} '{ct_name}'"


def _bulk_delete_ct(s, blueprint_id, row, ct_map):
    ct_name = (row.get("ct_label") or row.get("connectivity_template") or "").strip()
    vn_name = (row.get("vn_label") or "").strip()
    if not ct_name and vn_name:
        ct_name = f"Tagged VxLAN '{vn_name}'"
    if not ct_name:
        raise ValueError("ct_label (or vn_label) is required")
    policy_id = ct_map.get(ct_name)
    if not policy_id:
        return f"connectivity template '{ct_name}' not found — skipped"
    try:
        delete_connectivity_template(s, blueprint_id, policy_id)
    except Exception as e:
        if "404" in str(e) or "does not exist" in str(e):
            return f"connectivity template '{ct_name}' already deleted — skipped"
        raise
    return f"deleted connectivity template '{ct_name}'"


def _bulk_delete_vn(s, blueprint_id, row, existing, ct_map, dry_run=False):
    label = (row.get("label") or row.get("vn_label") or "").strip()
    if not label:
        raise ValueError("label is required")
    target = existing.get(label)
    if not target:
        return f"virtual network '{label}' not found — skipped"
    vn_id = target["id"]

    deleted_cts = []
    ct_map = _ct_label_map(s, blueprint_id)
    for ct_name in (f"Tagged VxLAN '{label}'", f"Untagged VxLAN '{label}'"):
        policy_id = ct_map.get(ct_name)
        if not policy_id:
            continue
        try:
            delete_connectivity_template(s, blueprint_id, policy_id)
        except Exception as exc:
            if "404" in str(exc) or "does not exist" in str(exc):
                continue
            raise
        deleted_cts.append(ct_name)
        if not dry_run:
            for _ in range(20):
                if policy_id not in _ct_label_map(s, blueprint_id).values():
                    break
                time.sleep(0.5)
            else:
                raise ValueError(
                    f"connectivity template '{ct_name}' did not finish deleting"
                )

    s.post(
        f"/blueprints/{blueprint_id}/delete-virtual-networks",
        {"virtual_network_ids": [vn_id]},
    )
    suffix = f" after deleting {len(deleted_cts)} generated CT(s)" if deleted_cts else ""
    return f"deleted virtual network '{label}'{suffix}"


def _bulk_delete_rz(
    s,
    blueprint_id,
    row,
    existing,
    virtual_networks,
    scheduled_vn_labels,
    dry_run=False,
):
    label = (row.get("label") or row.get("routing_zone") or "").strip()
    if not label:
        raise ValueError("label is required")
    target = existing.get(label)
    if not target:
        return f"routing zone '{label}' not found — skipped"
    rz_id, rz = target
    if (rz.get("sz_type") or "") == "l3_fabric":
        raise ValueError("refusing to delete the default fabric routing zone")

    dependents = {
        (vn or {}).get("label")
        for vn in virtual_networks.values()
        if (vn or {}).get("security_zone_id") == rz_id and (vn or {}).get("label")
    }
    missing = sorted(dependents - scheduled_vn_labels)
    if missing:
        raise ValueError(
            "routing zone still has Virtual Networks; add action=delete rows for: "
            + ", ".join(missing)
        )
    if not dry_run and dependents:
        for _ in range(20):
            current = (
                s.get(f"/blueprints/{blueprint_id}/virtual-networks")
                .get("virtual_networks")
                or {}
            )
            if not any(
                (vn or {}).get("security_zone_id") == rz_id
                for vn in current.values()
            ):
                break
            time.sleep(0.5)
        else:
            raise ValueError("dependent Virtual Networks did not finish deleting")

    s.post(
        f"/blueprints/{blueprint_id}/delete-security-zones",
        {"security_zone_ids": [rz_id]},
    )
    return f"deleted routing zone '{label}'"


def _bulk_add_port(s, blueprint_id, row, node_map, existing=None):
    system_class = (row.get("system_class") or "internal").strip().lower()
    label = (row.get("label") or "").strip()
    if not label:
        raise ValueError("label is required")
    if existing and label in existing:
        return f"system '{label}' already exists — skipped"
    hostname = (row.get("hostname") or label).strip()
    ld_id = (row.get("logical_device") or "").strip()
    leafs = _split_multi(row.get("leafs") or row.get("leaf"))
    ifaces = _split_multi(row.get("interfaces") or row.get("interface"))
    ops = _split_multi(row.get("op_states") or row.get("operation_state"))
    if not leafs or not ifaces:
        raise ValueError("leafs and interfaces are required")
    raw_type = (row.get("type") or "").strip().lower().replace("-", "_").replace(" ", "_")
    connection_type = (row.get("connection_type") or "").strip().lower()
    if not connection_type:
        connection_type = {
            "single": "single",
            "single_homed": "single",
            "singlehomed": "single",
            "lag": "lag",
            "esi": "esi",
        }.get(raw_type, "single")
    if connection_type == "lag" and len(leafs) == 1 and len(ifaces) > 1:
        leafs = leafs * len(ifaces)
    if len(leafs) != len(ifaces):
        raise ValueError(f"leafs ({len(leafs)}) and interfaces ({len(ifaces)}) count mismatch")
    links = []
    for i, (leaf, ifn) in enumerate(zip(leafs, ifaces)):
        sid = node_map.get(leaf)
        if not sid:
            raise ValueError(f"leaf '{leaf}' not found")
        links.append({
            "system_id": sid, "if_name": ifn,
            "operation_state": ops[i] if i < len(ops) else "up",
        })
    res = create_add_port_system(
        s, blueprint_id, system_class, label, hostname, ld_id, links,
        connection_type=connection_type,
        lag_mode=row.get("lag_mode"),
    )
    ct = res["connection_type"]
    return f"created {ct} {system_class} system '{label}' with {res['links_count']} link(s)"


def _leaf_iface_map(s, blueprint_id, node_id, cache):
    """if_name -> {id, type} for one leaf, from the interface graph (cached per leaf)."""
    if node_id not in cache:
        q = {"query": f"node('system',id='{node_id}').out('hosted_interfaces').node('interface',name='intf')"}
        items = (s.post(f"/blueprints/{blueprint_id}/qe", q) or {}).get("items") or []
        out = {}
        for it in items:
            i = it.get("intf") or {}
            name = i.get("if_name")
            if name:
                out[name] = {"id": i.get("id") or "", "type": (i.get("if_type") or "").lower()}
        cache[node_id] = out
    return cache[node_id]


def _bulk_interface_state(s, blueprint_id, row, node_map, iface_cache):
    leaf = (row.get("leaf") or "").strip()
    ifn = (row.get("interface") or row.get("if_name") or "").strip()
    state = (row.get("state") or row.get("operation_state") or "").strip().lower()
    raw_type = (row.get("type") or "").strip().lower().replace("-", "_").replace(" ", "_")
    if not state:
        state = {
            "set_down": "admin_down",
            "setdown": "admin_down",
            "set_up": "up",
            "setup": "up",
        }.get(raw_type, "")
    if state in ("down", "set_down", "setdown", "admin-down"):
        state = "admin_down"
    if state in ("set_up", "setup"):
        state = "up"
    if not leaf or not ifn:
        raise ValueError("leaf and interface are required")
    if state not in ("up", "admin_down"):
        raise ValueError("state must be 'up' or 'admin_down'")
    node_id = node_map.get(leaf)
    if not node_id:
        raise ValueError(f"leaf '{leaf}' not found")
    info = _leaf_iface_map(s, blueprint_id, node_id, iface_cache).get(ifn)
    if not info or not info["id"]:
        raise ValueError(f"interface '{ifn}' not found on leaf '{leaf}'")
    if info["type"] not in ("ethernet", "ip"):
        raise ValueError(f"interface '{ifn}' is {info['type'] or 'non-ethernet'} — op-state change not applicable")
    s.patch(f"/blueprints/{blueprint_id}/interface-operation-state", {"interfaces": {info["id"]: state}})
    return f"set {leaf} {ifn} {'down (admin_down)' if state == 'admin_down' else 'up'}"


class _DryRunSession:
    """Wraps a real ApstraSession for bulk dry-run: GETs hit Apstra (so all name→id
    resolution and validation run for real), but every write is a no-op. The bulk
    helpers run unchanged; only the actual POST/PUT/PATCH/DELETE is skipped."""
    def __init__(self, real):
        self._real = real
        self._n = 0

    def get(self, path):
        return self._real.get(path)

    def _fake(self):
        self._n += 1
        return {"id": f"dryrun-{self._n}", "ids": [f"dryrun-{self._n}"]}

    def post(self, path, json):
        if path.endswith("/qe"):
            return self._real.post(path, json)
        return self._fake()

    def put(self, path, json):
        return self._fake()

    def patch(self, path, json):
        return self._fake()

    def _write(self, method, path, json_body=None):
        return self._fake()


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/bulk-import", methods=["POST"])
def api_bulk_import(pod_id, blueprint_id):
    """Apply a CSV of RZ / VN / CT-assign rows in dependency order. Stages only —
    nothing deploys until the user commits. Returns a per-row result report.
    Pass dry_run:true to validate + preview the per-row plan without writing."""
    try:
        data = request.get_json(silent=True) or {}
        dry_run = bool(data.get("dry_run"))
        s = _DryRunSession(get_session(pod_id)) if dry_run else get_session(pod_id)
        csv_text = data.get("csv") or ""
        if not csv_text.strip():
            raise ValueError("CSV is empty")

        reader = _csv.DictReader(_io.StringIO(csv_text))
        rows = []
        for i, raw in enumerate(reader, start=2):  # line 1 = header
            row = {(k or "").strip().lower(): (v if v is not None else "") for k, v in raw.items()}
            if not any(str(v).strip() for v in row.values()):
                continue  # skip blank lines
            if (row.get("type") or "").strip().startswith("#"):
                continue  # skip comment / example rows (e.g. exported "# example" guide row)
            row["_line"] = i
            rows.append(row)

        for row in rows:
            try:
                row["_action"] = _bulk_action(row)
            except ValueError as exc:
                row["_action_error"] = str(exc)

        rz_rows = [
            r for r in rows
            if _bulk_type(r) == "routing_zone" and r.get("_action") == "upsert"
        ]
        rd_rows = [
            r for r in rows
            if not r.get("_action_error")
            and (
                _bulk_type(r) == "routing_zone_delete"
                or (_bulk_type(r) == "routing_zone" and r.get("_action") == "delete")
            )
        ]
        vn_rows = [
            r for r in rows
            if _bulk_type(r) == "virtual_network" and r.get("_action") == "upsert"
        ]
        vd_rows = [
            r for r in rows
            if not r.get("_action_error")
            and (
                _bulk_type(r) == "virtual_network_delete"
                or (_bulk_type(r) == "virtual_network" and r.get("_action") == "delete")
            )
        ]
        ct_rows = [
            r for r in rows
            if _bulk_type(r) == "ct_assign" and r.get("_action") == "upsert"
        ]
        ap_rows = [
            r for r in rows
            if _bulk_type(r) == "add_port" and r.get("_action") == "upsert"
        ]
        is_rows = [
            r for r in rows
            if _bulk_type(r) == "interface_state" and r.get("_action") == "upsert"
        ]
        cd_rows = [
            r for r in rows
            if not r.get("_action_error")
            and (
                _bulk_type(r) == "ct_delete"
                or (_bulk_type(r) == "ct_assign" and r.get("_action") == "delete")
            )
        ]
        bad_rows = [
            r for r in rows
            if _bulk_type(r) not in _BULK_ORDER
            or r.get("_action_error")
            or (
                r.get("_action") == "delete"
                and _bulk_type(r)
                not in ("routing_zone", "virtual_network", "ct_assign")
            )
        ]

        results = []

        def run(row, rtype, fn):
            try:
                msg = fn()
                if dry_run:
                    msg = f"would: {msg}"
                results.append({"line": row["_line"], "type": rtype, "status": "ok", "message": msg})
            except Exception as e:
                results.append({"line": row["_line"], "type": rtype, "status": "error", "message": str(e)})

        # Phase 1 — routing zones. Capture created ids (security-zones GET is eventually
        # consistent, so VN rows can't rely on it seeing a just-created RZ).
        created_rz = {}
        existing_rz = _sz_label_map(s, blueprint_id) if rz_rows else {}  # label -> id (for upsert)
        for r in rz_rows:
            run(r, "routing_zone", lambda r=r: _bulk_create_rz(s, blueprint_id, r, created_rz, existing_rz))

        # Phase 2 — virtual networks. Merge the freshly-created RZ ids over the GET map.
        if vn_rows:
            sz_map = _sz_label_map(s, blueprint_id)
            sz_map.update(created_rz)
            # Same bind targets as the VN form: redundancy groups (e.g. *_leaf_pair1) AND
            # individual leafs. A pair name binds the VN to both members in one entry.
            node_map = {t["label"]: t["id"] for t in discover_vn_bind_targets(s, blueprint_id)}
            existing_vn = {(v or {}).get("label"): vid  # label -> id (for upsert)
                           for vid, v in (s.get(f"/blueprints/{blueprint_id}/virtual-networks").get("virtual_networks", {}) or {}).items()
                           if (v or {}).get("label")}
            for r in vn_rows:
                run(r, "virtual_network", lambda r=r: _bulk_create_vn(s, blueprint_id, r, sz_map, node_map, existing_vn))

        # Phase 3 — CT assignment. VN-generated CTs appear asynchronously, so poll the CT
        # map until every referenced CT shows up (or a short timeout elapses).
        if ct_rows:
            wanted = set()
            for r in ct_rows:
                name = (r.get("ct_label") or r.get("connectivity_template") or "").strip()
                if not name and (r.get("vn_label") or "").strip():
                    name = f"Tagged VxLAN '{(r.get('vn_label') or '').strip()}'"
                if name:
                    wanted.add(name)
            ct_map = {}
            for _ in range(10):  # ~5s max
                ct_map = _ct_label_map(s, blueprint_id)
                if wanted.issubset(ct_map.keys()):
                    break
                time.sleep(0.5)
            app_point_cache = {}
            for r in ct_rows:
                run(r, "ct_assign", lambda r=r: _bulk_assign_ct(s, blueprint_id, r, ct_map, app_point_cache))

        # Phase 4 — Add Port (generic system + links). Independent of RZ/VN/CT.
        if ap_rows:
            ap_node_map = _leaf_node_map(s, blueprint_id)
            existing_sys = set(ap_node_map.keys())  # any system-label collision is rejected by Apstra
            for r in ap_rows:
                run(r, "add_port", lambda r=r: _bulk_add_port(s, blueprint_id, r, ap_node_map, existing_sys))

        # Phase 5 — interface operation state (bulk Set Up / Set Down). Independent.
        if is_rows:
            is_node_map = _leaf_node_map(s, blueprint_id)
            iface_cache = {}
            for r in is_rows:
                run(r, "interface_state", lambda r=r: _bulk_interface_state(s, blueprint_id, r, is_node_map, iface_cache))

        # Phase 6 — delete connectivity templates. Last, so any same-file assigns run first.
        if cd_rows:
            wanted = set()
            for r in cd_rows:
                name = (r.get("ct_label") or r.get("connectivity_template") or "").strip()
                if not name and (r.get("vn_label") or "").strip():
                    name = f"Tagged VxLAN '{(r.get('vn_label') or '').strip()}'"
                if name:
                    wanted.add(name)
            cd_ct_map = {}
            for _ in range(10):
                cd_ct_map = _ct_label_map(s, blueprint_id)
                if wanted.issubset(cd_ct_map.keys()):
                    break
                time.sleep(0.5)
            for r in cd_rows:
                run(r, "ct_delete", lambda r=r: _bulk_delete_ct(s, blueprint_id, r, cd_ct_map))

        # Phase 7 — delete Virtual Networks. Generated CTs are removed first.
        if vd_rows:
            current_vns = (
                s.get(f"/blueprints/{blueprint_id}/virtual-networks")
                .get("virtual_networks")
                or {}
            )
            vd_map = {
                (vn or {}).get("label"): {"id": vn_id, "data": vn}
                for vn_id, vn in current_vns.items()
                if (vn or {}).get("label")
            }
            vd_ct_map = _ct_label_map(s, blueprint_id)
            for r in vd_rows:
                run(
                    r,
                    "virtual_network delete",
                    lambda r=r: _bulk_delete_vn(
                        s, blueprint_id, r, vd_map, vd_ct_map, dry_run
                    ),
                )

        # Phase 8 — delete Routing Zones after all scheduled VN deletes.
        if rd_rows:
            current_rzs = (
                s.get(f"/blueprints/{blueprint_id}/security-zones").get("items")
                or {}
            )
            rd_map = {
                (rz or {}).get("label"): (rz_id, rz)
                for rz_id, rz in current_rzs.items()
                if (rz or {}).get("label")
            }
            current_vns = (
                s.get(f"/blueprints/{blueprint_id}/virtual-networks")
                .get("virtual_networks")
                or {}
            )
            scheduled_vn_labels = {
                (r.get("label") or r.get("vn_label") or "").strip()
                for r in vd_rows
            }
            for r in rd_rows:
                run(
                    r,
                    "routing_zone delete",
                    lambda r=r: _bulk_delete_rz(
                        s,
                        blueprint_id,
                        r,
                        rd_map,
                        current_vns,
                        scheduled_vn_labels,
                        dry_run,
                    ),
                )

        for r in bad_rows:
            results.append({
                "line": r["_line"], "type": (r.get("type") or "?"),
                "status": "error",
                "message": (
                    r.get("_action_error")
                    or (
                        f"action=delete is not supported for type '{r.get('type')}'"
                        if r.get("_action") == "delete"
                        else f"unknown row type '{r.get('type')}'"
                    )
                ),
            })

        results.sort(key=lambda x: x["line"])
        ok = sum(1 for x in results if x["status"] == "ok")
        errors = sum(1 for x in results if x["status"] == "error")
        return jsonify({"dry_run": dry_run, "results": results, "ok": ok, "errors": errors, "total": len(results)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Add Port: catalog, compatible ports, create (internal/external) ───────────
@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/add-port/logical-devices")
def api_add_port_logical_devices(pod_id, blueprint_id):
    try:
        s = get_session(pod_id)
        devices = fetch_approved_logical_devices(s)
        return jsonify({"logical_devices": [
            {"id": d["id"], "display_name": d["display_name"],
             "speed": d["speed"], "link_count": d["link_count"]}
            for d in devices
        ]})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/add-port/ports")
def api_add_port_ports(pod_id, blueprint_id):
    try:
        s = get_session(pod_id)
        speed = (request.args.get("speed") or "").strip()
        if not speed:
            raise ValueError("speed query parameter is required (e.g. 1G, 10G)")
        return jsonify({"ports": discover_add_ports(s, blueprint_id, speed=speed), "speed": speed})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


def create_add_port_system(s, blueprint_id, system_class, label, hostname, ld_id, links_in,
                           connection_type="single", lag_mode=None):
    """Create one Internal/External generic system + its switch links.
    connection_type: 'single' (no LAG), 'lag' (LACP on one leaf), 'esi' (dual-homed
    across a leaf pair). LAG/ESI share one link_group_label + lag_mode.
    Re-validates everything server-side before any write. Stages only."""
    system_class = (system_class or "internal").strip().lower()
    if system_class not in ("internal", "external"):
        raise ValueError("system_class must be 'internal' or 'external'")
    label = (label or "").strip()
    hostname = (hostname or label).strip()
    ld_id = (ld_id or "").strip()
    if not label:
        raise ValueError("Name is required")
    if ld_id not in ADD_PORT_BY_ID:
        raise ValueError(f"logical_device must be one of: {', '.join(ADD_PORT_BY_ID)}")

    spec = ADD_PORT_BY_ID[ld_id]
    required = spec["link_count"]
    speed = spec["speed"]
    if len(links_in) != required:
        raise ValueError(f"{ld_id} requires exactly {required} link(s); got {len(links_in)}")

    connection_type = (connection_type or "single").strip().lower()
    if connection_type not in ("single", "lag", "esi"):
        raise ValueError("connection_type must be 'single', 'lag', or 'esi'")
    if connection_type != "single":
        lag_mode = (lag_mode or "lacp_active").strip()
        if lag_mode not in ("lacp_active", "lacp_passive", "static_lag"):
            raise ValueError("lag_mode must be lacp_active, lacp_passive, or static_lag")
        if required < 2:
            raise ValueError(f"{connection_type.upper()} needs a 2-link logical device (AOS-2x*)")
    else:
        lag_mode = None

    # Authoritative current free-port set for this speed.
    available = discover_add_ports(s, blueprint_id, speed=speed)
    by_key = {(p["system_id"], p["if_name"]): p for p in available}

    chosen = []
    seen_phys = set()  # (system_id, port_id)
    racks = set()
    for raw in links_in:
        sid = (raw.get("system_id") or "").strip()
        if_name = (raw.get("if_name") or "").strip()
        op = (raw.get("operation_state") or "up").strip().lower()
        if op not in ("up", "admin_down"):
            raise ValueError(f"operation_state must be 'up' or 'admin_down' (got '{op}')")
        port = by_key.get((sid, if_name))
        if not port:
            raise ValueError(f"Port {if_name} on {sid} is not an available {speed} server port")
        tid = as_int(raw.get("transformation_id"))
        if tid is not None and tid != port["transformation_id"]:
            raise ValueError(f"transformation_id mismatch for {if_name} on {sid}")
        phys = (sid, port["port_id"])
        if phys in seen_phys:
            raise ValueError(f"Physical port {if_name} on {sid} selected more than once")
        seen_phys.add(phys)
        racks.add(port["rack_id"])
        chosen.append({"port": port, "op": op})

    if system_class == "internal" and len(racks) > 1:
        raise ValueError("Internal generic system links must all be in the same rack")

    # Topology guard rails for LAG / ESI.
    leafs = {c["port"]["system_id"] for c in chosen}
    if connection_type == "lag" and len(leafs) != 1:
        raise ValueError("LAG links must all be on the same leaf")
    if connection_type == "esi":
        if len(leafs) != 2:
            raise ValueError("ESI needs one link on each leaf of a redundancy pair")
        rg_map = leaf_redundancy_map(s, blueprint_id)
        rgs = {rg_map.get(sid) for sid in leafs}
        if None in rgs or len(rgs) != 1:
            raise ValueError("ESI leafs must be the two members of one redundancy pair")

    link_group_label = f"{label}-lag" if lag_mode else None
    ld_full = next(d["full"] for d in fetch_approved_logical_devices(s) if d["id"] == ld_id)

    def link_body(c, system_field):
        return {
            "switch": {
                "system_id": c["port"]["system_id"],
                "if_name": c["port"]["if_name"],
                "transformation_id": c["port"]["transformation_id"],
                "operation_state": c["op"],
            },
            "system": system_field,
            "link_group_label": link_group_label,
            "lag_mode": lag_mode,
        }

    if system_class == "internal":
        body = {
            "new_systems": [{
                "system_type": "server",
                "label": label,
                "hostname": hostname,
                "logical_device": ld_full,
                "port_channel_id_min": 0,
                "port_channel_id_max": 0,
            }],
            "links": [dict(link_body(c, {}), new_system_index=0) for c in chosen],
        }
        created = s.post(f"/blueprints/{blueprint_id}/switch-system-links", body)
        new_system_id = None
    else:
        ext_body = {"label": label, "hostname": hostname, "logical_device": ld_full}
        ext = s.post(f"/blueprints/{blueprint_id}/external-generic-systems", ext_body)
        new_system_id = ext.get("id") or (ext.get("ids") or [None])[0]
        if not new_system_id:
            raise ValueError(f"External system created but no id returned: {ext}")
        try:
            body = {"links": [link_body(c, {"system_id": new_system_id}) for c in chosen]}
            created = s.post(f"/blueprints/{blueprint_id}/switch-system-links", body)
        except Exception as link_err:
            # Roll back the orphaned external system so staging stays clean.
            try:
                s._write("DELETE", f"/blueprints/{blueprint_id}/external-generic-systems/{new_system_id}", None)
            except Exception:
                pass
            raise ValueError(f"Link creation failed, external system rolled back: {link_err}")

    return {"created": created, "system_class": system_class, "connection_type": connection_type,
            "new_system_id": new_system_id, "links_count": len(chosen)}


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/add-port", methods=["POST"])
def api_add_port_create(pod_id, blueprint_id):
    """Create an Internal or External generic system and its switch links (no LAG)."""
    try:
        s = get_session(pod_id)
        data = request.get_json(silent=True) or {}
        result = create_add_port_system(
            s, blueprint_id,
            data.get("system_class"), data.get("label"), data.get("hostname"),
            data.get("logical_device"), data.get("links") or [],
            connection_type=data.get("connection_type") or "single",
            lag_mode=data.get("lag_mode"),
        )
        nodes_back = safe_get(s, f"/blueprints/{blueprint_id}/nodes?node_type=system", {})
        cabling_back = safe_get(s, f"/blueprints/{blueprint_id}/experience/web/cabling-map", {})
        result["node_count"] = len((nodes_back.get("nodes") or {}))
        result["cabling_version"] = (cabling_back or {}).get("version")
        return jsonify(result)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/diff")
def api_blueprint_diff(pod_id, blueprint_id):
    try:
        s = get_session(pod_id)
        return jsonify(redact_config(s.get(f"/blueprints/{blueprint_id}/diff")))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/diff-status")
def api_blueprint_diff_status(pod_id, blueprint_id):
    try:
        s = get_session(pod_id)
        return jsonify(read_blueprint_diff_status(s, blueprint_id))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/commit", methods=["PUT"])
def api_blueprint_commit(pod_id, blueprint_id):
    try:
        with settings_store.lock:
            intent = settings_store.load(json.dumps([pod_id, blueprint_id]))
            if intent.get("last_error"):
                return jsonify(error="System Settings Apply is incomplete. Preview and reconcile before Commit."), 409
        with microseg_store.lock:
            microseg_intent = microseg_store.load("microseg:" + json.dumps([pod_id, blueprint_id]))
            if microseg_intent.get("last_error"):
                return jsonify(error="MicroSegmentation Apply is incomplete. Refresh, Preview, and Retry before Commit."), 409
        s = get_session(pod_id)
        managed = microseg_intent.get("managed") or {}
        if managed:
            actual = {item.get("label"): canonical_configlet(item) for item in
                      s.get(f"/blueprints/{blueprint_id}/configlets").get("items", [])}
            drift = [entry.get("label") for entry in managed.values()
                     if entry.get("payload") and actual.get(entry.get("label")) != entry["payload"]]
            if drift:
                return jsonify(error="MicroSegmentation drift detected. Refresh and reconcile before Commit."), 409
        data = request.get_json(silent=True) or {}
        status = read_blueprint_diff_status(s, blueprint_id)
        # diff-status returns staging_version (verified vs Apstra 6.1.1 OpenAPI).
        version = status.get("staging_version")
        if version is None:
            raise ValueError(f"Could not find staging_version in diff-status: {status}")
        digest = s.get(f"/blueprints/{blueprint_id}/diff").get("digest")
        if not isinstance(digest, dict) or not any(
                (digest.get(kind) or {}).get(change, 0)
                for kind in ("node", "relationship") for change in ("added", "changed", "removed")):
            return jsonify(error="There are no logical staged changes to commit."), 409
        if status.get("status") != "completed" or not clean_blueprint_validation(s, blueprint_id):
            return jsonify(error="Blueprint validation is not clean/current. Review errors and warnings first."), 409
        checked = s.get(f"/blueprints/{blueprint_id}/commit-check-result")
        summary = checked.get("blueprint") or {}
        systems = checked.get("systems") or {}
        if (summary.get("state") != "success" or summary.get("validity") != "fresh"
                or summary.get("blueprint_version") != version or not systems
                or any(v.get("state") != "success" or v.get("validity") != "fresh"
                       or v.get("blueprint_version") != version for v in systems.values())):
            return jsonify(error="Run commit-check and wait for fresh successful results on every device before Commit."), 409
        if read_blueprint_diff_status(s, blueprint_id).get("staging_version") != version:
            return jsonify(error="Blueprint changed during validation. Review and check again."), 409
        body = {
            "version": version,
            "description": data.get("description") or "Apstra Lab Monitor commit",
        }
        deployed = s.put(f"/blueprints/{blueprint_id}/deploy", body)
        return jsonify({"deployed": deployed, "payload": body})
    except Exception as e:
        return jsonify({"error": redact_config(str(e))}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/review")
def api_blueprint_review(pod_id, blueprint_id):
    try:
        s = get_session(pod_id)
        base = f"/blueprints/{blueprint_id}"
        return jsonify(redact_config({"status": s.get(base + "/diff-status"),
            "validation": s.get(base + "/errors"), "diff": s.get(base + "/diff")}))
    except Exception:
        return jsonify(error="Unable to read blueprint review. Refresh and retry."), 502


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/commit-check", methods=["GET", "POST"])
def api_blueprint_commit_check(pod_id, blueprint_id):
    try:
        s = get_session(pod_id)
        base = f"/blueprints/{blueprint_id}"
        if request.method == "POST":
            status = s.get(base + "/diff-status")
            version = status.get("staging_version")
            if status.get("status") != "completed" or version is None or not clean_blueprint_validation(s, blueprint_id):
                return jsonify(error="Resolve blueprint validation errors/warnings before commit-check."), 409
            s.post(base + "/commit-check", {})
            return jsonify(state="pending", version=version), 202
        return jsonify(redact_config(s.get(base + "/commit-check-result")))
    except Exception:
        return jsonify(error="Commit-check unavailable or rejected. No deployment was requested."), 502


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/revert", methods=["POST"])
def api_blueprint_revert(pod_id, blueprint_id):
    """Discard ALL staged (uncommitted) changes — resets staging to the last committed
    version. Apstra POST /revert (empty body, 202). Destructive: cannot be undone."""
    try:
        s = get_session(pod_id)
        reverted = s.post(f"/blueprints/{blueprint_id}/revert", {})
        with settings_store.lock:
            scope = json.dumps([pod_id, blueprint_id])
            intent = settings_store.load(scope)
            intent.pop("last_error", None)
            settings_store.save(scope, intent)
        with microseg_store.lock:
            scope = "microseg:" + json.dumps([pod_id, blueprint_id])
            intent = microseg_store.load(scope)
            if "draft" in intent:
                intent.pop("last_error", None)
                microseg_store.save(scope, intent)
        return jsonify({"reverted": reverted or {"status": "ok"}})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Anomalies (full detail) ───────────────────────────────────────────────────
@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/anomalies")
def api_anomalies(pod_id, blueprint_id):
    try:
        s = get_session(pod_id)

        # System node label lookup
        sys_nodes = safe_get(s, f"/blueprints/{blueprint_id}/nodes?node_type=system", {})
        sys_map   = {nid: n.get("label", nid) for nid, n in sys_nodes.get("nodes", {}).items()}

        # Fetch all anomalies
        raw = s.get(f"/blueprints/{blueprint_id}/anomalies")
        items = raw.get("items", [])

        result = []
        for a in items:
            identity = a.get("identity") or {}
            sys_id   = identity.get("system_id", "")

            # Build a human-readable detail string from identity fields
            detail_parts = []
            for k, v in identity.items():
                if k == "system_id":
                    continue        # shown separately as device name
                if v is not None and v != "":
                    detail_parts.append(f"{k}: {v}")

            result.append({
                "id":         a.get("id") or "",
                "severity":   a.get("severity") or "",
                "type":       a.get("type") or "",
                "sub_type":   a.get("anomaly_type") or a.get("sub_type") or "",
                "device":     sys_map.get(sys_id, sys_id) or "",
                "system_id":  sys_id or "",
                "detail":     ", ".join(detail_parts),
                "identity":   identity,
                "actual":     str(a.get("actual", "")) if a.get("actual") is not None else "",
                "expected":   str(a.get("expected", "")) if a.get("expected") is not None else "",
                "last_seen":  a.get("last_seen") or a.get("timestamp") or "",
            })

        # Sort: critical first, then warning, then by type
        sev_order = {"critical": 0, "warning": 1, "info": 2}
        result.sort(key=lambda x: (sev_order.get(x["severity"], 9), x["type"] or "", x["device"] or ""))

        # Summary counts
        by_type = {}
        by_sev  = {}
        for a in result:
            t = a["type"] or "other"
            sv = a["severity"] or "unknown"
            by_type[t]  = by_type.get(t, 0) + 1
            by_sev[sv]  = by_sev.get(sv, 0) + 1

        return jsonify({
            "anomalies":  result,
            "total":      len(result),
            "by_type":    by_type,
            "by_severity": by_sev,
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Switches / Active Topology ────────────────────────────────────────────────
@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/switches")
def api_switches(pod_id, blueprint_id):
    try:
        s = get_session(pod_id)

        # All system nodes in blueprint
        nodes_raw = s.get(f"/blueprints/{blueprint_id}/nodes?node_type=system")
        nodes     = nodes_raw.get("nodes", {})

        # All system agents (for connection state + mgmt IP)
        agents_raw = safe_get(s, "/system-agents", {})
        agents     = agents_raw.get("items", [])

        # Build lookup: system_id → agent info
        agent_by_sysid = {}
        for ag in agents:
            sid = ag.get("status", {}).get("system_id", "")
            if sid:
                agent_by_sysid[sid] = {
                    "state":   ag.get("status", {}).get("state", "unknown"),
                    "mgmt_ip": ag.get("management_ip", ""),
                    "error":   ag.get("status", {}).get("error", ""),
                    "agent_id": ag.get("id", ""),
                    "platform": ag.get("platform", ""),
                }

        result = []
        for node_id, node in nodes.items():
            sys_id  = node.get("system_id", "")
            ag_info = agent_by_sysid.get(sys_id, {})
            deploy_mode = node.get("deploy_mode", "unknown")

            # Determine operational status
            ag_state = ag_info.get("state", "unknown")
            if deploy_mode == "undeploy":
                op_status = "undeployed"
            elif ag_state == "connected":
                op_status = "connected"
            elif ag_state in ("connecting", ""):
                op_status = "connecting"
            elif ag_state == "error":
                op_status = "error"
            elif not sys_id:
                op_status = "unassigned"
            else:
                op_status = ag_state or "unknown"

            result.append({
                "id":          node_id,
                "label":       node.get("label", "Unknown"),
                "role":        node.get("role", ""),
                "deploy_mode": deploy_mode,
                "system_id":   sys_id,
                "op_status":   op_status,
                "mgmt_ip":     ag_info.get("mgmt_ip", ""),
                "platform":    ag_info.get("platform", ""),
                "agent_error": ag_info.get("error", ""),
                "hostname":    node.get("hostname", ""),
                "position":    node.get("position", ""),
            })

        result.sort(key=lambda x: (
            {"spine": 0, "leaf": 1, "access": 2, "superspine": 0}.get(x["role"], 3),
            x["label"] or ""
        ))
        return jsonify({"switches": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/switches/<node_id>")
def api_switch_detail(pod_id, blueprint_id, node_id):
    try:
        s    = get_session(pod_id)
        node = s.get(f"/blueprints/{blueprint_id}/nodes/{node_id}")
        return jsonify(node)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/switches/<node_id>/interfaces")
def api_switch_interfaces(pod_id, blueprint_id, node_id):
    try:
        s = get_session(pod_id)
        cabling_map = s.get(f"/blueprints/{blueprint_id}/cabling-map")

        # Pass 1 — cabling-map gives physical peer/link/speed (keyed by interface id),
        # and a full row list used as a fallback if the interface graph is unavailable.
        enrich = {}
        cabling_rows = []
        seen = set()
        for link in cabling_map.get("links") or []:
            endpoints = link.get("endpoints") or []
            local_endpoint = next(
                (e for e in endpoints if (e.get("system") or {}).get("id") == node_id), None)
            if not local_endpoint:
                continue
            interface = local_endpoint.get("interface") or {}
            interface_id = interface.get("id") or ""
            peer_endpoint = next((e for e in endpoints if e is not local_endpoint), {})
            peer_system = peer_endpoint.get("system") or {}
            peer_interface = peer_endpoint.get("interface") or {}
            peer_label = peer_system.get("label") or peer_system.get("id") or ""
            peer_if_name = peer_interface.get("if_name") or ""
            peer = f"{peer_label}:{peer_if_name}" if (peer_label and peer_if_name) else (peer_label or peer_if_name)
            info = {
                "peer": peer, "peer_system": peer_label, "peer_interface": peer_if_name,
                "link_id": link.get("id") or "", "link_role": link.get("role") or "",
                "speed": link.get("speed") or "",
            }
            if interface_id:
                enrich[interface_id] = info
            if interface_id and interface_id not in seen:
                seen.add(interface_id)
                cabling_rows.append({
                    "id": interface_id, "name": interface.get("if_name") or "",
                    "description": interface.get("description") or "",
                    "type": interface.get("if_type") or link.get("type") or "",
                    "operation_state": (interface.get("operation_state") or "unknown").lower(),
                    "lag_mode": interface.get("lag_mode") or "",
                    "port_channel_id": interface.get("port_channel_id"),
                    "ipv4_address": interface.get("ipv4_addr") or "",
                    "ipv6_address": interface.get("ipv6_addr") or "",
                    **info, "tags": interface.get("tags") or [],
                })

        # Pass 2 — interface graph is authoritative: it also lists aggregate (ae*/
        # port_channel) and loopback interfaces that have no physical cabling link.
        DISPLAY_TYPES = {"ethernet", "ip", "port_channel", "loopback"}
        interfaces = []
        try:
            q = {"query": f"node('system',id='{node_id}').out('hosted_interfaces').node('interface',name='intf')"}
            items = (s.post(f"/blueprints/{blueprint_id}/qe", q) or {}).get("items") or []
            graph_seen = set()
            for it in items:
                i = it.get("intf") or {}
                name = i.get("if_name")
                iid = i.get("id") or ""
                if not name or (i.get("if_type") or "") not in DISPLAY_TYPES or iid in graph_seen:
                    continue
                graph_seen.add(iid)
                e = enrich.get(iid, {})
                interfaces.append({
                    "id": iid, "name": name,
                    "description": i.get("description") or "",
                    "type": i.get("if_type") or "",
                    "operation_state": (i.get("operation_state") or "unknown").lower(),
                    "lag_mode": i.get("lag_mode") or "",
                    "port_channel_id": i.get("port_channel_id"),
                    "ipv4_address": i.get("ipv4_addr") or "",
                    "ipv6_address": i.get("ipv6_addr") or "",
                    "peer": e.get("peer") or i.get("description") or "",
                    "peer_system": e.get("peer_system") or "",
                    "peer_interface": e.get("peer_interface") or "",
                    "link_id": e.get("link_id") or "",
                    "link_role": e.get("link_role") or "",
                    "speed": e.get("speed") or "",
                    "tags": i.get("tags") or [],
                })
            if not interfaces:
                interfaces = cabling_rows  # graph returned nothing usable
        except Exception:
            interfaces = cabling_rows      # graph query failed — never regress

        interfaces.sort(key=lambda row: natural_interface_key(row["name"]))
        return jsonify({
            "interfaces": interfaces,
            "up_count": sum(1 for row in interfaces if row["operation_state"] in ("up", "enabled")),
            "down_count": sum(1 for row in interfaces if row["operation_state"] not in ("up", "enabled")),
            "total_count": len(interfaces),
            "source_version": cabling_map.get("version"),
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route(
    "/api/pods/<pod_id>/blueprints/<blueprint_id>/switches/<node_id>/interfaces/<interface_id>",
    methods=["PATCH"],
)
def api_switch_interface_operation_state(pod_id, blueprint_id, node_id, interface_id):
    try:
        data = request.get_json(silent=True) or {}
        operation_state = (data.get("operation_state") or "").strip().lower()
        if operation_state not in ("up", "admin_down"):
            raise ValueError("operation_state must be 'up' or 'admin_down'")

        s = get_session(pod_id)
        cabling_map = s.get(f"/blueprints/{blueprint_id}/cabling-map")
        current = None
        for link in cabling_map.get("links") or []:
            for endpoint in link.get("endpoints") or []:
                system = endpoint.get("system") or {}
                interface = endpoint.get("interface") or {}
                if system.get("id") == node_id and interface.get("id") == interface_id:
                    current = {
                        "name": interface.get("if_name") or interface_id,
                        "type": interface.get("if_type") or link.get("type") or "",
                        "operation_state": (interface.get("operation_state") or "unknown").lower(),
                    }
                    break
            if current:
                break

        if not current:
            raise ValueError("Interface does not belong to the selected switch")
        if current["type"] not in ("ethernet", "ip"):
            raise ValueError("Only ethernet and ip interfaces support operation state changes")

        payload = {"interfaces": {interface_id: operation_state}}
        s.patch(f"/blueprints/{blueprint_id}/interface-operation-state", payload)

        updated_state = None
        for attempt in range(6):
            read_back = s.get(f"/blueprints/{blueprint_id}/cabling-map")
            for link in read_back.get("links") or []:
                for endpoint in link.get("endpoints") or []:
                    system = endpoint.get("system") or {}
                    interface = endpoint.get("interface") or {}
                    if system.get("id") == node_id and interface.get("id") == interface_id:
                        updated_state = (interface.get("operation_state") or "unknown").lower()
                        break
                if updated_state:
                    break
            if updated_state == operation_state:
                break
            if attempt < 5:
                time.sleep(0.2)

        return jsonify({
            "staged": True,
            "interface_id": interface_id,
            "interface_name": current["name"],
            "previous_state": current["operation_state"],
            "operation_state": updated_state or operation_state,
            "payload": payload,
        })
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Configlets tied to blueprint ─────────────────────────────────────────────
@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/configlets")
def api_configlets(pod_id, blueprint_id):
    try:
        s = get_session(pod_id)
        data  = s.get(f"/blueprints/{blueprint_id}/configlets")
        items = data.get("items", [])

        result = []
        for entry in items:
            cfg       = entry.get("configlet") or {}
            condition = entry.get("condition", "")
            entry_id  = entry.get("id", "")

            generators = []
            for gen in cfg.get("generators", []):
                generators.append({
                    "config_style":           gen.get("config_style", ""),
                    "section":                gen.get("section", ""),
                    "template_text":          redact_config(gen.get("template_text", "")),
                    "negation_template_text": redact_config(gen.get("negation_template_text", "")),
                })

            result.append({
                "id":           entry_id,
                "label":        cfg.get("display_name") or cfg.get("label") or "Unnamed",
                "node_label":   entry.get("label") or "",
                "source":       ("MicroSegmentation" if (entry.get("label") or "").startswith("alm-mseg-")
                                  else "System Settings" if (entry.get("label") or "").startswith("alm-")
                                  else "Apstra / Custom"),
                "condition":    condition,
                "generator_count": len(generators),
                "generators":   generators,
                "config_styles": list({g["config_style"] for g in generators if g["config_style"]}),
                "sections":      list({g["section"]       for g in generators if g["section"]}),
            })

        result.sort(key=lambda x: x["label"] or "")
        catalog_map = catalog_configlet_map(s)
        presets = []
        for preset in PREDEFINED_CONFIGLETS:
            synced = catalog_map.get(preset["configlet"]["display_name"])
            presets.append({
                "id": preset["id"],
                "label": preset["label"],
                "description": preset.get("description", ""),
                "requires_property_set": bool(preset.get("property_set")),
                "synced": bool(synced),
                "catalog_id": synced.get("id") if synced else None,
                "sections": list({g.get("section") for g in preset["configlet"]["generators"] if g.get("section")}),
                "config_styles": list({g.get("config_style") for g in preset["configlet"]["generators"] if g.get("config_style")}),
            })
        return jsonify({
            "configlets": result,
            "presets": presets,
            "total": len(result),
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/configlets/presets/apply", methods=["POST"])
@app.route("/api/pods/<pod_id>/configlet-presets/apply", methods=["POST"])
def api_apply_configlet_presets(pod_id, blueprint_id=None):
    """Sync selected presets into the global Design > Configlets catalog.
    blueprint_id is accepted for URL/UI continuity only — catalog sync is
    pod-wide, not blueprint-scoped. Assigning a synced configlet to a
    blueprint is a manual step done afterward in Apstra."""
    try:
        body = request.get_json(force=True) or {}
        preset_ids = body.get("preset_ids") or []
        if isinstance(preset_ids, str):
            preset_ids = [preset_ids]
        preset_ids = [str(pid) for pid in preset_ids if str(pid or "").strip()]
        if not preset_ids:
            raise ValueError("Select at least one predefined configlet")

        s = get_session(pod_id)
        results = []
        for preset_id in preset_ids:
            results.append(sync_predefined_configlet_to_catalog(s, preset_id))
        return jsonify({"results": results, "total": len(results)})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/blueprints/<blueprint_id>/configlets/presets/remove", methods=["POST"])
@app.route("/api/pods/<pod_id>/configlet-presets/remove", methods=["POST"])
def api_remove_configlet_presets(pod_id, blueprint_id=None):
    """Remove selected presets from the global Design > Configlets catalog."""
    try:
        body = request.get_json(force=True) or {}
        preset_ids = body.get("preset_ids") or []
        if isinstance(preset_ids, str):
            preset_ids = [preset_ids]
        preset_ids = [str(pid) for pid in preset_ids if str(pid or "").strip()]
        if not preset_ids:
            raise ValueError("Select at least one predefined configlet")

        s = get_session(pod_id)
        results = []
        for preset_id in preset_ids:
            results.append(remove_predefined_configlet_from_catalog(s, preset_id))
        return jsonify({"results": results, "total": len(results)})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_id>/configlet-presets")
def api_pod_configlet_presets(pod_id):
    try:
        catalog = catalog_configlet_map(get_session(pod_id))
        return jsonify(presets=[{"id": p["id"], "label": p["label"], "description": p.get("description", ""),
            "synced": p["configlet"]["display_name"] in catalog, "requires_property_set": bool(p.get("property_set")),
            "sections": sorted({g["section"] for g in p["configlet"]["generators"]})} for p in PREDEFINED_CONFIGLETS])
    except Exception:
        return jsonify(error="Unable to read POD Configlet catalog"), 502


# ─── Entry Point ──────────────────────────────────────────────────────────────
if __name__ == "__main__":
    from waitress import serve

    print(f"🚀  Apstra Lab Monitor — {len(PODS)} PODs configured")
    print(f"    Initialising sessions…")
    init_sessions()
    threading.Thread(target=backup_scheduler_loop, daemon=True).start()
    connected = sum(1 for s in _sessions.values() if s.connected)
    print(f"    Connected: {connected}/{len(PODS)} PODs")
    print(f"    Dashboard → http://localhost:{FLASK_PORT}")
    serve(app, host="0.0.0.0", port=FLASK_PORT)
