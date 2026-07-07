import json
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

import pytest

import app as monitor


TEST_PREFIX = "codex-test-"
PHYSICAL_LINK_RE = re.compile(r"\[\d+\]$")


def pytest_collection_modifyitems(config, items):
    if os.environ.get("APSTRA_LIVE_TEST") == "1":
        return
    skip = pytest.mark.skip(
        reason="Set APSTRA_LIVE_TEST=1 to run stage-only tests against the pilot Apstra unit"
    )
    for item in items:
        if item.get_closest_marker("live"):
            item.add_marker(skip)


@dataclass
class LiveHarness:
    session: object
    pod_id: str
    blueprint_id: str
    run_id: str
    owned_labels: set = field(default_factory=set)
    owned_rz_ids: set = field(default_factory=set)
    owned_vn_ids: set = field(default_factory=set)
    owned_ct_ids: set = field(default_factory=set)
    owned_system_ids: dict = field(default_factory=dict)
    cleanup_errors: list = field(default_factory=list)

    def label(self, suffix):
        value = f"{TEST_PREFIX}{self.run_id}-{suffix}"
        self.owned_labels.add(value)
        return value

    def get(self, path):
        return self.session.get(path)

    def post(self, path, body):
        return self.session.post(path, body)

    def patch(self, path, body):
        return self.session.patch(path, body)

    def delete(self, path):
        return self.session._write("DELETE", path, None)

    def wait_for(self, fn, description, timeout=12, interval=0.4):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            last = fn()
            if last:
                return last
            time.sleep(interval)
        raise AssertionError(f"Timed out waiting for {description}; last value={last!r}")

    def diff(self):
        return self.get(f"/blueprints/{self.blueprint_id}/diff")

    def diff_digest(self):
        diff = self.diff()
        return diff.get("digest") or {
            "node": diff.get("node") or {},
            "relationship": diff.get("relationship") or {},
        }

    def assert_no_owned_residue(self):
        sources = {
            "diff": self.diff(),
            "security_zones": self.get(f"/blueprints/{self.blueprint_id}/security-zones"),
            "virtual_networks": self.get(f"/blueprints/{self.blueprint_id}/virtual-networks"),
            "endpoint_policies": self.get(f"/blueprints/{self.blueprint_id}/endpoint-policies"),
            "systems": self.get(f"/blueprints/{self.blueprint_id}/nodes?node_type=system"),
            "cabling_map": self.get(f"/blueprints/{self.blueprint_id}/cabling-map"),
        }
        residue = []
        for name, payload in sources.items():
            text = json.dumps(payload, sort_keys=True)
            for label in sorted(self.owned_labels):
                if label in text:
                    residue.append(f"{name}: {label}")
        assert not residue, "Live-test residue remains:\n" + "\n".join(residue)

    def security_zones(self):
        return self.get(f"/blueprints/{self.blueprint_id}/security-zones").get("items") or {}

    def virtual_networks(self):
        return (
            self.get(f"/blueprints/{self.blueprint_id}/virtual-networks")
            .get("virtual_networks")
            or {}
        )

    def endpoint_policies(self):
        return self.get(f"/blueprints/{self.blueprint_id}/endpoint-policies").get(
            "endpoint_policies"
        ) or []

    def systems(self):
        return (
            self.get(f"/blueprints/{self.blueprint_id}/nodes?node_type=system")
            .get("nodes")
            or {}
        )

    def cabling_links(self):
        return self.get(f"/blueprints/{self.blueprint_id}/cabling-map").get("links") or []

    def find_rz(self, label):
        for object_id, obj in self.security_zones().items():
            if (obj or {}).get("label") == label:
                return object_id, obj
        return None

    def find_vn(self, label):
        for object_id, obj in self.virtual_networks().items():
            if (obj or {}).get("label") == label:
                return object_id, obj
        return None

    def find_ct(self, label):
        for obj in self.endpoint_policies():
            if (obj or {}).get("visible") and (obj or {}).get("label") == label:
                return obj
        return None

    def find_system(self, label):
        for object_id, obj in self.systems().items():
            if (obj or {}).get("label") == label:
                return object_id, obj
        return None

    def physical_links_for_label(self, label):
        return [
            link
            for link in self.cabling_links()
            if label in ((link or {}).get("id") or "")
            and PHYSICAL_LINK_RE.search((link or {}).get("id") or "")
        ]

    def register_system(self, label, external=False):
        found = self.wait_for(
            lambda: self.find_system(label),
            f"system {label}",
        )
        system_id = found[0]
        self.owned_system_ids[system_id] = {"label": label, "external": external}
        return system_id, found[1]

    def free_vlan(self):
        used = set()
        for vn in self.virtual_networks().values():
            for binding in (vn or {}).get("bound_to") or []:
                vlan = (binding or {}).get("vlan_id")
                if vlan is not None:
                    used.add(int(vlan))
        for vlan in range(3900, 3000, -1):
            if vlan not in used:
                return vlan
        raise AssertionError("No free pilot VLAN in 3001-3900")

    def free_vni(self):
        used = {
            str((vn or {}).get("vn_id"))
            for vn in self.virtual_networks().values()
            if (vn or {}).get("vn_id") is not None
        }
        used.update(
            str((rz or {}).get("vni_id"))
            for rz in self.security_zones().values()
            if (rz or {}).get("vni_id") is not None
        )
        for value in range(16770000, 16000000, -1):
            if str(value) not in used:
                return value
        raise AssertionError("No free pilot VNI in test range")

    def free_vnis(self, count):
        used = {
            str((vn or {}).get("vn_id"))
            for vn in self.virtual_networks().values()
            if (vn or {}).get("vn_id") is not None
        }
        used.update(
            str((rz or {}).get("vni_id"))
            for rz in self.security_zones().values()
            if (rz or {}).get("vni_id") is not None
        )
        values = []
        for value in range(16770000, 16000000, -1):
            if str(value) not in used:
                values.append(value)
            if len(values) == count:
                return values
        raise AssertionError(f"No {count} free pilot VNIs in test range")

    def adopt_owned_objects(self):
        for object_id, obj in self.security_zones().items():
            if (obj or {}).get("label") in self.owned_labels:
                self.owned_rz_ids.add(object_id)
        for object_id, obj in self.virtual_networks().items():
            if (obj or {}).get("label") in self.owned_labels:
                self.owned_vn_ids.add(object_id)
        for policy in self.endpoint_policies():
            if (
                policy.get("visible")
                and any(label in (policy.get("label") or "") for label in self.owned_labels)
            ):
                self.owned_ct_ids.add(policy["id"])
        for object_id, obj in self.systems().items():
            label = (obj or {}).get("label") or ""
            if label in self.owned_labels:
                self.owned_system_ids[object_id] = {
                    "label": label,
                    "external": bool((obj or {}).get("external")),
                }

    def cleanup_system(self, system_id):
        owned = self.owned_system_ids.get(system_id)
        if not owned:
            raise AssertionError(f"Refusing cleanup for unowned system {system_id}")
        current = self.systems().get(system_id)
        if current and (current.get("label") or "") != owned["label"]:
            raise AssertionError(f"System ownership mismatch for {system_id}")

        link_ids = [
            link["id"]
            for link in self.physical_links_for_label(owned["label"])
            if link.get("id")
        ]
        if link_ids:
            self.post(
                f"/blueprints/{self.blueprint_id}/delete-switch-system-links",
                {"link_ids": link_ids},
            )
        if owned["external"]:
            try:
                self.delete(
                    f"/blueprints/{self.blueprint_id}/external-generic-systems/{system_id}"
                )
            except Exception as exc:
                if "404" not in str(exc) and "does not exist" not in str(exc):
                    raise
        self.wait_for(
            lambda: self.find_system(owned["label"]) is None,
            f"system {owned['label']} cleanup",
        )
        self.owned_system_ids.pop(system_id, None)

    def cleanup_ct(self, policy_id):
        if policy_id not in self.owned_ct_ids:
            raise AssertionError(f"Refusing cleanup for unowned CT {policy_id}")
        try:
            monitor.delete_connectivity_template(
                self.session, self.blueprint_id, policy_id
            )
        except Exception as exc:
            if "404" not in str(exc) and "does not exist" not in str(exc):
                raise
        self.wait_for(
            lambda: all((p or {}).get("id") != policy_id for p in self.endpoint_policies()),
            f"CT {policy_id} cleanup",
        )
        self.owned_ct_ids.discard(policy_id)

    def cleanup_vn(self, vn_id):
        if vn_id not in self.owned_vn_ids:
            raise AssertionError(f"Refusing cleanup for unowned VN {vn_id}")
        self.post(
            f"/blueprints/{self.blueprint_id}/delete-virtual-networks",
            {"virtual_network_ids": [vn_id]},
        )
        self.wait_for(
            lambda: vn_id not in self.virtual_networks(),
            f"VN {vn_id} cleanup",
        )
        self.owned_vn_ids.discard(vn_id)

    def cleanup_rz(self, rz_id):
        if rz_id not in self.owned_rz_ids:
            raise AssertionError(f"Refusing cleanup for unowned RZ {rz_id}")
        target = self.security_zones().get(rz_id) or {}
        if (target.get("sz_type") or "") == "l3_fabric":
            raise AssertionError("Refusing to delete default fabric routing zone")
        self.post(
            f"/blueprints/{self.blueprint_id}/delete-security-zones",
            {"security_zone_ids": [rz_id]},
        )
        self.wait_for(
            lambda: rz_id not in self.security_zones(),
            f"RZ {rz_id} cleanup",
        )
        self.owned_rz_ids.discard(rz_id)

    def cleanup_all(self):
        self.adopt_owned_objects()
        for system_id in list(self.owned_system_ids):
            try:
                self.cleanup_system(system_id)
            except Exception as exc:
                self.cleanup_errors.append(f"system {system_id}: {exc}")
        for policy_id in list(self.owned_ct_ids):
            try:
                self.cleanup_ct(policy_id)
            except Exception as exc:
                self.cleanup_errors.append(f"CT {policy_id}: {exc}")
        for vn_id in list(self.owned_vn_ids):
            try:
                self.cleanup_vn(vn_id)
            except Exception as exc:
                self.cleanup_errors.append(f"VN {vn_id}: {exc}")
        for rz_id in list(self.owned_rz_ids):
            try:
                self.cleanup_rz(rz_id)
            except Exception as exc:
                self.cleanup_errors.append(f"RZ {rz_id}: {exc}")


@pytest.fixture(scope="session")
def live():
    if os.environ.get("APSTRA_LIVE_TEST") != "1":
        pytest.skip("Set APSTRA_LIVE_TEST=1 to run live pilot tests")

    pod_id = os.environ.get("APSTRA_TEST_POD", "pod1")
    blueprint_id = os.environ.get(
        "APSTRA_TEST_BLUEPRINT", "3a06d7b9-42ef-415b-8d0b-071658f9adbf"
    )
    run_id = datetime.now(timezone.utc).strftime("%m%d%H%M%S")
    session = monitor.get_session(pod_id)
    assert session.connected, f"Pilot POD {pod_id} is not connected: {session.error}"

    harness = LiveHarness(session, pod_id, blueprint_id, run_id)
    preflight = json.dumps(
        {
            "diff": harness.diff(),
            "systems": harness.systems(),
            "security_zones": harness.security_zones(),
            "virtual_networks": harness.virtual_networks(),
            "endpoint_policies": harness.endpoint_policies(),
            "cabling_map": harness.cabling_links(),
        }
    )
    assert TEST_PREFIX not in preflight, (
        "Pre-existing codex-test-* residue found. Clean it manually before running."
    )

    yield harness

    harness.cleanup_all()
    if harness.cleanup_errors:
        pytest.fail("Cleanup failures:\n" + "\n".join(harness.cleanup_errors), pytrace=False)
    harness.assert_no_owned_residue()


@pytest.fixture(autouse=True)
def preserve_blueprint_diff(request):
    if os.environ.get("APSTRA_LIVE_TEST") != "1":
        yield
        return

    harness = request.getfixturevalue("live")
    before = harness.diff_digest()
    yield
    harness.cleanup_all()
    if harness.cleanup_errors:
        errors = list(harness.cleanup_errors)
        harness.cleanup_errors.clear()
        pytest.fail("Cleanup failures:\n" + "\n".join(errors), pytrace=False)
    harness.assert_no_owned_residue()
    after = harness.diff_digest()
    assert after == before, (
        "Blueprint diff digest changed during the live test.\n"
        f"before={before}\nafter={after}"
    )
