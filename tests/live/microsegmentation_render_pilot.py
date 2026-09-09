"""Stage-only MicroSegmentation render pilot for an unsupported virtual lab.

This runs the compiler directly to prove that generated Configlets reach
Apstra's rendered configuration on a virtual/unsupported platform. It
never deploys, never calls blueprint-wide revert, and removes only objects with
the unique run prefix it created.

Run:
  APSTRA_LIVE_TEST=1 APSTRA_BLUEPRINT=evpn-vex-virtual \
    .venv/bin/python tests/live/microsegmentation_render_pilot.py
"""
import json
import os
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from apstra_client import ApstraSession, load_pods
from services.microsegmentation import compile_intent, validate_intent
from services.system_settings import path_id, redact_config


def _clean(digest):
    return not any(value for section in (digest or {}).values() for value in section.values())


def main():
    if os.environ.get("APSTRA_LIVE_TEST") != "1":
        raise RuntimeError("Set APSTRA_LIVE_TEST=1 explicitly")
    pod_id = os.environ.get("APSTRA_POD", "pod1")
    pod = next(item for item in load_pods("pods.yaml") if item["id"] == pod_id)
    session = ApstraSession(pod, verify=False)
    if not session.connected:
        raise RuntimeError("Apstra login failed")
    blueprint = os.environ["APSTRA_BLUEPRINT"]
    base = "/blueprints/" + path_id(blueprint)
    baseline = session.get(base + "/diff").get("digest")
    if not _clean(baseline):
        raise RuntimeError("Render pilot requires a zero blueprint diff digest")

    leaves = [dict(node, id=node_id) for node_id, node in
              (session.get(base + "/nodes?node_type=system").get("nodes") or {}).items()
              if node.get("role") == "leaf" and node.get("system_id")]
    if not leaves:
        raise RuntimeError("No assigned leaf found")
    leaf = sorted(leaves, key=lambda value: value.get("label") or value["id"])[0]
    intent = validate_intent({
        "enforcement": "egress",
        "tags": [{"id": "web", "name": "Web", "value": 10},
                 {"id": "db", "name": "DB", "value": 20}],
        "profiles": [{"id": "render-profile", "name": "Render Pilot",
                      "encapsulation_style": "enterprise", "rules": [
            {"id": "web-prefix", "name": "Web Prefix", "match_type": "ipv4",
             "value": "10.10.10.0/24", "tag_id": "web"},
        ]}],
        "assignments": {leaf["id"]: "render-profile"},
        "matrix": {"web:db": "allow"},
    })
    compiled = compile_intent(intent, "prepare") + compile_intent(intent, "policy")
    prefix = "codex-mseg-render-" + uuid.uuid4().hex[:10]
    created_nodes, created_catalog = [], []
    try:
        for index, item in enumerate(compiled, 1):
            label = "%s-%02d" % (prefix, index)
            configlet = {"display_name": label, "ref_archs": ["two_stage_l3clos"],
                         "generators": [{"config_style": "junos", "section": "set_based_system",
                                         "template_text": item["configuration"],
                                         "negation_template_text": ""}]}
            catalog = session.post("/design/configlets", configlet)
            created_catalog.append(catalog["id"])
            assignment = session.post(base + "/configlets", {
                "label": label,
                "condition": "system_id in " + json.dumps([leaf["system_id"]]),
                "configlet": {key: value for key, value in configlet.items() if key != "ref_archs"},
            })
            created_nodes.append(assignment["id"])

        expected = [item["group"] for item in compiled]
        for _ in range(30):
            rendered = session.get(base + "/nodes/" + path_id(leaf["id"]) + "/config-rendering").get("config") or ""
            if all(group in rendered for group in expected):
                break
            time.sleep(1)
        else:
            raise RuntimeError("Generated groups did not appear in rendered configuration")
        if "term DEFAULT-DENY then discard" not in rendered:
            raise RuntimeError("Explicit default discard is absent from rendered configuration")
        errors = session.get(base + "/errors")
        print("RENDERED", leaf.get("label"), "groups", len(expected), "default-discard yes", flush=True)
        print("VALIDATION", "errors", errors.get("errors_count"), "warnings", errors.get("warnings_count"),
              "(virtual platform result is evidence only)", flush=True)
    finally:
        for node_id in reversed(created_nodes):
            session._write("DELETE", base + "/configlets/" + path_id(node_id), None)
        for configlet_id in reversed(created_catalog):
            session._write("DELETE", "/design/configlets/" + path_id(configlet_id), None)
        for _ in range(30):
            after = session.get(base + "/diff").get("digest")
            if after == baseline:
                break
            time.sleep(1)
        print("CLEANUP", json.dumps(after, sort_keys=True), flush=True)
        if after != baseline:
            raise RuntimeError("Cleanup diff differs from baseline; inspect exact run prefix " + prefix)
    print("PASS: render-only pilot; no deployment and no enforcement claim", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("FAIL:", redact_config(str(error)), flush=True)
        sys.exit(1)
