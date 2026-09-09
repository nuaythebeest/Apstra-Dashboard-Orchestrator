import copy
import json

import pytest
from flask import Flask

from services.microsegmentation import MicrosegError, compile_intent, register, validate_intent


class FakeApstra:
    """Strict API double: every unplanned controller call fails the test."""

    def __init__(self):
        self.version = 10
        self.deployed_version = 10
        self.calls = []
        self.fail = None
        self.nodes = {
            "leaf1": {"label": "Leaf1", "role": "leaf", "system_id": "SER1", "model": "QFX5120-48Y", "version": "24.4R1"},
            "leaf2": {"label": "Leaf2", "role": "leaf", "system_id": "SER2", "model": "QFX5120-48Y", "version": "24.4R1"},
        }
        self.systems = []
        self.redundancy = {}
        self.configlets = {}
        self.catalog = {}

    def get(self, path):
        if path.endswith("/nodes?node_type=system"):
            return {"nodes": copy.deepcopy(self.nodes)}
        if path == "/design/configlets":
            return {"items": [dict(copy.deepcopy(v), id=k) for k, v in self.catalog.items()]}
        if path == "/systems":
            return {"items": copy.deepcopy(self.systems)}
        if path.endswith("/configlets"):
            return {"items": [dict(copy.deepcopy(v), id=k) for k, v in self.configlets.items()]}
        if path.endswith("/diff-status"):
            return {"staging_version": self.version, "deployed_version": self.deployed_version}
        if path.endswith("/config-rendering"):
            text = "set system host-name lab\n"
            sid = self.nodes[path.split("/")[-2]]["system_id"]
            for item in self.configlets.values():
                targets = json.loads(item["condition"].split(" in ", 1)[1])
                if sid in targets:
                    text += "\n" + item["configlet"]["generators"][0]["template_text"]
            return {"config": text}
        raise AssertionError("Unexpected GET " + path)

    def _write(self, method, path, body):
        self.calls.append((method, path, copy.deepcopy(body)))
        if self.fail and self.fail in path:
            raise RuntimeError("simulated upstream failure")
        collection = self.catalog if path.startswith("/design/") else self.configlets
        key = path.rsplit("/", 1)[-1]
        if method == "POST":
            key = "id-" + str(len(collection) + 1)
            collection[key] = copy.deepcopy(body)
            if path.startswith("/blueprints/"):
                self.version += 1
            return {"id": key}
        if method == "DELETE":
            collection.pop(key, None)
        else:
            collection[key] = copy.deepcopy(body)
        if path.startswith("/blueprints/"):
            self.version += 1
        return {}

    def post(self, path, body):
        if path.endswith("/qe"):
            return {"items": [{"rg": {"id": group}, "s": {"id": node}}
                              for node, group in self.redundancy.items()]}
        return self._write("POST", path, body)
    def put(self, path, body): return self._write("PUT", path, body)


def intent(revision=0):
    return {
        "revision": revision,
        "enforcement": "egress",
        "tags": [{"id": "web", "name": "Web", "value": 10}, {"id": "db", "name": "DB", "value": 20}],
        "profiles": [{"id": "profile-a", "name": "Profile A", "encapsulation_style": "service_provider", "rules": [
            {"id": "r1", "name": "Web subnet", "match_type": "ipv4", "value": "10.10.10.0/24", "tag_id": "web"},
            {"id": "r2", "name": "DB port VLAN", "match_type": "interface_vlan", "interface": "xe-0/0/7", "vlan_id": 20, "tag_id": "db"},
        ]}],
        "assignments": {"leaf1": "profile-a", "leaf2": "profile-a"},
        "matrix": {"web:db": "allow"},
    }


def test_save_preview_apply_is_idempotent_and_compiles_default_deny(tmp_path):
    app = Flask(__name__); session = FakeApstra()
    register(app, lambda pod: session, tmp_path)
    client = app.test_client(); base = "/api/pods/p/blueprints/b/microsegmentation"
    saved = client.put(base + "/draft", json=intent())
    assert saved.status_code == 200
    prepare = client.post(base + "/preview", json={"phase": "prepare"})
    assert client.post(base + "/apply", json={"token": prepare.json["token"]}).status_code == 200
    session.deployed_version = session.version
    session.calls.clear()
    preview = client.post(base + "/preview", json={"phase": "policy"})
    assert preview.status_code == 200 and session.calls == []
    rendered = "\n".join(x["configuration"] for x in preview.json["configlets"])
    assert "no-longest-prefix-match" in rendered
    assert "filter PROFILE-A-L2 no-longest-prefix-match" not in rendered
    assert "from gbp-src-tag 10" in rendered
    assert "from gbp-dst-tag 20" in rendered
    assert "then count GBP-10-20" in rendered
    assert "term DEFAULT-DENY then discard" in rendered
    assert client.post(base + "/apply", json={"token": preview.json["token"]}).status_code == 200
    first_count = len(session.calls)
    preview = client.post(base + "/preview", json={"phase": "policy"})
    assert client.post(base + "/apply", json={"token": preview.json["token"]}).status_code == 200
    assert len(session.calls) == first_count


def test_compiler_uses_ingress_only_when_selected_and_prepare_is_separate():
    data = validate_intent(dict(intent(), enforcement="ingress"))
    prepare = compile_intent(data, phase="prepare")
    assert len(prepare) == 1
    assert "vxlan-gbp-profile" in prepare[0]["configuration"]
    assert "gbp ingress-enforcement" in prepare[0]["configuration"]
    policy = compile_intent(data, phase="policy")
    assert all("vxlan-gbp-profile" not in x["configuration"] for x in policy)


def test_compiler_uses_profile_and_policy_names_for_junos_objects():
    body = intent()
    body["profiles"][0]["name"] = "GBP Tag / Production"
    body["policy_filter_name"] = "GBP Policy / Production"

    rendered = "\n".join(item["configuration"] for item in compile_intent(body, phase="policy"))

    assert "filter GBP-TAG-PRODUCTION-IPV4 micro-segmentation" in rendered
    assert "filter GBP-TAG-PRODUCTION-L2 micro-segmentation" in rendered
    assert "filter GBP-POLICY-PRODUCTION term T-10-20" in rendered
    assert "then count GBP-POLICY-PRODUCTION-10-20" in rendered
    assert "then count GBP-POLICY-PRODUCTION-DEFAULT-DENY" in rendered
    assert "ALM-GBP-" not in rendered
    # The app-owned configuration groups deliberately remain internal so
    # reconciliation, drift detection, and rollback have stable ownership.
    assert "set groups alm_mseg_policy" in rendered


def test_profile_names_that_normalize_to_the_same_filter_base_are_rejected():
    body = intent()
    second = copy.deepcopy(body["profiles"][0])
    second["id"] = "profile-b"
    second["name"] = "GBP TAG"
    body["profiles"][0]["name"] = "GBP-Tag"
    body["profiles"].append(second)
    with pytest.raises(MicrosegError, match="unique Junos filter names"):
        validate_intent(body)


def test_policy_filter_name_reserves_space_for_counter_names():
    body = intent()
    body["policy_filter_name"] = "P" * 51
    with pytest.raises(MicrosegError, match="policy filter name"):
        validate_intent(body)


def test_policy_apply_is_blocked_until_exact_prepare_is_deployed(tmp_path):
    app = Flask(__name__); session = FakeApstra(); register(app, lambda pod: session, tmp_path)
    client = app.test_client(); base = "/api/pods/p/blueprints/b/microsegmentation"
    client.put(base + "/draft", json=intent())
    preview = client.post(base + "/preview", json={"phase": "policy"})
    assert "Prepare Switches" in " ".join(preview.json["conflicts"])
    assert client.post(base + "/apply", json={"token": preview.json["token"]}).status_code == 409
    assert session.calls == []


def test_policy_blocks_an_assigned_profile_without_classification_rules(tmp_path):
    app = Flask(__name__); session = FakeApstra(); register(app, lambda pod: session, tmp_path)
    client = app.test_client(); base = "/api/pods/p/blueprints/b/microsegmentation"
    body = intent(); body["profiles"][0]["rules"] = []
    client.put(base + "/draft", json=body)
    prepare = client.post(base + "/preview", json={"phase": "prepare"})
    client.post(base + "/apply", json={"token": prepare.json["token"]})
    session.deployed_version = session.version
    policy = client.post(base + "/preview", json={"phase": "policy"})
    assert "no classification rules" in " ".join(policy.json["conflicts"])
    assert client.post(base + "/apply", json={"token": policy.json["token"]}).status_code == 409


def test_policy_edit_does_not_require_hardware_prepare_again(tmp_path):
    app = Flask(__name__); session = FakeApstra(); register(app, lambda pod: session, tmp_path)
    client = app.test_client(); base = "/api/pods/p/blueprints/b/microsegmentation"
    client.put(base + "/draft", json=intent())
    prepare = client.post(base + "/preview", json={"phase": "prepare"})
    client.post(base + "/apply", json={"token": prepare.json["token"]})
    session.deployed_version = session.version

    current = client.get(base).json
    changed = dict(current["draft"], revision=current["revision"])
    changed["matrix"]["db:web"] = "allow"
    assert client.put(base + "/draft", json=changed).status_code == 200
    policy = client.post(base + "/preview", json={"phase": "policy"})
    assert "Prepare Switches" not in " ".join(policy.json["conflicts"])


def test_removing_enrollment_keeps_prepared_hardware_target(tmp_path):
    app = Flask(__name__); session = FakeApstra(); register(app, lambda pod: session, tmp_path)
    client = app.test_client(); base = "/api/pods/p/blueprints/b/microsegmentation"
    client.put(base + "/draft", json=intent())
    prepare = client.post(base + "/preview", json={"phase": "prepare"})
    client.post(base + "/apply", json={"token": prepare.json["token"]})
    session.deployed_version = session.version

    current = client.get(base).json
    changed = dict(current["draft"], revision=current["revision"], assignments={"leaf1": "profile-a"})
    assert client.put(base + "/draft", json=changed).status_code == 200
    policy = client.post(base + "/preview", json={"phase": "policy"})
    assert "Prepare Switches" not in " ".join(policy.json["conflicts"])
    prepare_again = client.post(base + "/preview", json={"phase": "prepare"})
    prepare_configlet = next(x for x in prepare_again.json["configlets"] if x["label"].startswith("alm-mseg-"))
    assert sorted(prepare_configlet["targets"]) == ["Leaf1", "Leaf2"]


def test_removing_all_enrollment_deletes_policy_but_keeps_hardware_prepare(tmp_path):
    app = Flask(__name__); session = FakeApstra(); register(app, lambda pod: session, tmp_path)
    client = app.test_client(); base = "/api/pods/p/blueprints/b/microsegmentation"
    client.put(base + "/draft", json=intent())
    prepare = client.post(base + "/preview", json={"phase": "prepare"})
    client.post(base + "/apply", json={"token": prepare.json["token"]})
    session.deployed_version = session.version
    policy = client.post(base + "/preview", json={"phase": "policy"})
    client.post(base + "/apply", json={"token": policy.json["token"]})

    current = client.get(base).json
    changed = dict(current["draft"], revision=current["revision"], assignments={})
    assert client.put(base + "/draft", json=changed).status_code == 200
    removal = client.post(base + "/preview", json={"phase": "policy"})
    assert removal.status_code == 200
    assert removal.json["conflicts"] == []
    assert {item["action"] for item in removal.json["configlets"]} == {"delete"}
    assert client.post(base + "/apply", json={"token": removal.json["token"]}).status_code == 200
    labels = {item["label"] for item in session.configlets.values()}
    assert len(labels) == 1
    assert next(iter(labels)).startswith("alm-mseg-")


def test_switch_status_distinguishes_prepared_staged_and_deployed(tmp_path):
    app = Flask(__name__); session = FakeApstra(); register(app, lambda pod: session, tmp_path)
    client = app.test_client(); base = "/api/pods/p/blueprints/b/microsegmentation"
    client.put(base + "/draft", json=intent())
    prepare = client.post(base + "/preview", json={"phase": "prepare"})
    client.post(base + "/apply", json={"token": prepare.json["token"]})
    session.deployed_version = session.version
    assert {s["status"] for s in client.get(base).json["switches"]} == {"Prepared"}

    policy = client.post(base + "/preview", json={"phase": "policy"})
    client.post(base + "/apply", json={"token": policy.json["token"]})
    assert {s["status"] for s in client.get(base).json["switches"]} == {"Staged"}
    session.deployed_version = session.version
    assert {s["status"] for s in client.get(base).json["switches"]} == {"Deployed"}


def test_capability_uses_live_system_facts_when_blueprint_node_has_no_model(tmp_path):
    app = Flask(__name__); session = FakeApstra()
    session.nodes["leaf1"].pop("model"); session.nodes["leaf1"].pop("version")
    session.systems = [{"device_key": "SER1", "facts": {
        "hw_model": "QFX5120-48Y", "os_family": "Junos", "os_version": "24.4R1-S2"
    }}]
    register(app, lambda pod: session, tmp_path)
    leaf1 = next(s for s in app.test_client().get(
        "/api/pods/p/blueprints/b/microsegmentation").json["switches"] if s["id"] == "leaf1")
    assert leaf1["supported"] is True
    assert leaf1["model"] == "QFX5120-48Y"
    assert leaf1["version"] == "24.4R1-S2"


def test_unsupported_platform_is_warning_only_and_can_preview_configuration(tmp_path):
    app = Flask(__name__); session = FakeApstra()
    for node in session.nodes.values():
        node.update(model="VIRTUAL-EX9214", version="22.2R3.15")
    register(app, lambda pod: session, tmp_path)
    client = app.test_client(); base = "/api/pods/p/blueprints/b/microsegmentation"
    assert client.put(base + "/draft", json=intent()).status_code == 200
    preview = client.post(base + "/preview", json={"phase": "prepare"})
    assert preview.status_code == 200
    assert preview.json["conflicts"] == []
    assert "24.4" in " ".join(preview.json["warnings"])
    assert "vxlan-gbp-profile" in preview.json["configlets"][0]["configuration"]
    listing = client.get(base).json
    assert {switch["status"] for switch in listing["switches"]} == {"Needs preparation"}
    assert all(switch["supported"] is False for switch in listing["switches"])


def test_interface_vlan_requires_confirmed_service_provider_encapsulation():
    body = intent(); body["profiles"][0]["encapsulation_style"] = "enterprise"
    with pytest.raises(MicrosegError, match="Service Provider"):
        validate_intent(body)


def test_redundancy_group_requires_complete_membership_and_one_profile(tmp_path):
    app = Flask(__name__); session = FakeApstra()
    session.redundancy = {"leaf1": "rg1", "leaf2": "rg1"}
    register(app, lambda pod: session, tmp_path); client = app.test_client()
    base = "/api/pods/p/blueprints/b/microsegmentation"
    body = intent(); body["assignments"] = {"leaf1": "profile-a"}
    client.put(base + "/draft", json=body)
    preview = client.post(base + "/preview", json={"phase": "prepare"})
    assert "complete set" in " ".join(preview.json["conflicts"])


@pytest.mark.parametrize("rule", [
    {"match_type": "tcp", "value": "443"},
    {"match_type": "ipv4", "value": "10.0.0.0/99"},
    {"match_type": "interface_vlan", "interface": "xe-0/0/7", "vlan_id": 5000},
])
def test_unsupported_or_invalid_classification_is_rejected(rule):
    body = intent(); body["profiles"][0]["rules"][0].update(rule)
    with pytest.raises(MicrosegError):
        validate_intent(body)


def test_mixed_mac_and_ip_tags_are_allowed_when_no_endpoint_overlap_is_known():
    """A profile alone cannot prove that its MAC and IP rules hit one endpoint."""
    body = intent()
    body["profiles"][0]["rules"] = [
        {"id": "r1", "name": "Web A", "match_type": "ipv4", "value": "10.0.10.0/24", "tag_id": "web"},
        {"id": "r2", "name": "DB", "match_type": "ipv4", "value": "10.0.20.0/24", "tag_id": "db"},
        {"id": "r3", "name": "Web B", "match_type": "ipv4", "value": "10.1.10.0/24", "tag_id": "web"},
        {"id": "r4", "name": "MAC", "match_type": "mac", "value": "00:11:22:33:44:55", "tag_id": "web"},
    ]

    validated = validate_intent(body)
    rendered = "\n".join(item["configuration"] for item in compile_intent(validated, "policy"))

    assert "filter PROFILE-A-IPV4" in rendered
    assert "filter PROFILE-A-L2" in rendered
    assert "then gbp-tag 10" in rendered
    assert "then gbp-tag 20" in rendered


def test_policy_preview_warns_for_mixed_mac_and_ip_tags_without_blocking_draft(tmp_path):
    app = Flask(__name__); session = FakeApstra(); register(app, lambda pod: session, tmp_path)
    client = app.test_client(); base = "/api/pods/p/blueprints/b/microsegmentation"
    body = intent()
    body["profiles"][0]["rules"] = [
        {"id": "r1", "name": "Web", "match_type": "ipv4", "value": "10.0.10.0/24", "tag_id": "web"},
        {"id": "r2", "name": "DB", "match_type": "ipv4", "value": "10.0.20.0/24", "tag_id": "db"},
        {"id": "r3", "name": "MAC", "match_type": "mac", "value": "00:11:22:33:44:55", "tag_id": "web"},
    ]

    assert client.put(base + "/draft", json=body).status_code == 200
    preview = client.post(base + "/preview", json={"phase": "policy"})

    assert preview.status_code == 200
    assert any("MAC and IP rules" in warning for warning in preview.json["warnings"])
    assert not any("MAC/IP" in conflict for conflict in preview.json["conflicts"])


def test_import_never_enrolls_switches_and_stale_preview_cannot_apply(tmp_path):
    app = Flask(__name__); session = FakeApstra(); register(app, lambda pod: session, tmp_path)
    client = app.test_client(); base = "/api/pods/p/blueprints/b/microsegmentation"
    body = intent(); body["schema_version"] = 1
    result = client.post(base + "/import", json=body)
    assert result.status_code == 200
    assert client.get(base).json["draft"]["assignments"] == {}
    preview = client.post(base + "/preview", json={"phase": "policy"})
    assert preview.status_code == 409  # no enrolled switches after import


def test_partial_apply_persists_error_and_retry_does_not_duplicate_catalog(tmp_path):
    app = Flask(__name__); session = FakeApstra(); register(app, lambda pod: session, tmp_path)
    client = app.test_client(); base = "/api/pods/p/blueprints/b/microsegmentation"
    client.put(base + "/draft", json=intent())
    prepare = client.post(base + "/preview", json={"phase": "prepare"})
    assert client.post(base + "/apply", json={"token": prepare.json["token"]}).status_code == 200
    session.deployed_version = session.version
    preview = client.post(base + "/preview", json={"phase": "policy"})
    session.fail = "/blueprints/b/configlets"
    assert client.post(base + "/apply", json={"token": preview.json["token"]}).status_code == 409
    assert client.get(base).json["last_error"]
    assert len(session.catalog) == 2  # preparation plus the policy object created before failure
    session.fail = None
    preview = client.post(base + "/preview", json={"phase": "policy"})
    assert client.post(base + "/apply", json={"token": preview.json["token"]}).status_code == 200
    assert len(session.catalog) == len(session.configlets) == 3


def test_partial_apply_can_be_undone_without_blueprint_revert(tmp_path):
    app = Flask(__name__); session = FakeApstra(); register(app, lambda pod: session, tmp_path)
    client = app.test_client(); base = "/api/pods/p/blueprints/b/microsegmentation"
    client.put(base + "/draft", json=intent())
    prepare = client.post(base + "/preview", json={"phase": "prepare"})
    client.post(base + "/apply", json={"token": prepare.json["token"]})
    session.deployed_version = session.version
    policy = client.post(base + "/preview", json={"phase": "policy"})
    session.fail = "/blueprints/b/configlets"
    assert client.post(base + "/apply", json={"token": policy.json["token"]}).status_code == 409
    session.fail = None

    undone = client.post(base + "/undo")
    assert undone.status_code == 200
    assert client.get(base).json["last_error"] is None
    assert len(session.configlets) == 1  # sticky Prepare remains
    assert all(not path.endswith("/revert") for _, path, _ in session.calls)
    policy = client.post(base + "/preview", json={"phase": "policy"})
    assert policy.status_code == 200 and policy.json["conflicts"] == []


def test_tag_with_references_cannot_be_removed():
    body = intent(); body["tags"] = [body["tags"][0]]
    with pytest.raises(MicrosegError, match="unknown tag"):
        validate_intent(body)


@pytest.mark.parametrize("field,value", [("tag", "not-a-number"), ("vlan", "not-a-number")])
def test_nonnumeric_input_is_a_validation_error(field, value):
    body = intent()
    if field == "tag":
        body["tags"][0]["value"] = value
    else:
        body["profiles"][0]["rules"][1]["vlan_id"] = value
    with pytest.raises(MicrosegError):
        validate_intent(body)
