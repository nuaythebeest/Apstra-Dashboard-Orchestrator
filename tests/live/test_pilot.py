import csv
import io
import json
import time

import pytest

import app as monitor


pytestmark = pytest.mark.live


def _link(port, state="up"):
    return {
        "system_id": port["system_id"],
        "if_name": port["if_name"],
        "transformation_id": port["transformation_id"],
        "operation_state": state,
    }


def _hostname(live, suffix):
    return f"ct{live.run_id}{suffix}"[:32]


def _graph_interfaces(live, system_id):
    query = {
        "query": (
            f"node('system',id='{system_id}')"
            ".out('hosted_interfaces').node('interface',name='intf')"
        )
    }
    return [
        item.get("intf") or {}
        for item in live.post(f"/blueprints/{live.blueprint_id}/qe", query).get("items")
        or []
    ]


def _state_candidate(live):
    nodes = monitor._leaf_node_map(live.session, live.blueprint_id)
    for leaf_label, system_id in sorted(nodes.items()):
        for interface in _graph_interfaces(live, system_id):
            if (
                interface.get("id")
                and interface.get("if_name")
                and (interface.get("if_type") or "").lower() in ("ethernet", "ip")
            ):
                return {
                    "leaf_label": leaf_label,
                    "system_id": system_id,
                    "if_name": interface["if_name"],
                    "interface_id": interface["id"],
                    "operation_state": (
                        interface.get("operation_state") or "up"
                    ).lower(),
                }
    raise AssertionError("Pilot has no ethernet/ip interface for operation-state testing")


def _ct_candidate(live, policy_id):
    raw = live.get(
        f"/blueprints/{live.blueprint_id}/endpoint-policies/{policy_id}/application-points"
    )
    points = []
    monitor._walk_ct_app_points(
        raw.get("application_points") or {}, policy_id, "", points
    )
    return next(p for p in points if p["interface_id"] and not p["used"])


def _create_rz(live, label):
    created = live.post(
        f"/blueprints/{live.blueprint_id}/security-zones",
        {
            "label": label,
            "vrf_name": label[-15:],
            "sz_type": "evpn",
            "vni_id": live.free_vni(),
        },
    )
    rz_id = created.get("id")
    assert rz_id
    live.owned_rz_ids.add(rz_id)
    return rz_id


def _create_vn(live, label, rz_id, bind_target, tagged=False):
    vlan = live.free_vlan()
    vni = live.free_vni()
    created = live.post(
        f"/blueprints/{live.blueprint_id}/virtual-networks",
        {
            "label": label,
            "security_zone_id": rz_id,
            "vn_type": "vxlan",
            "vn_id": str(vni),
            "ipv4_enabled": True,
            "ipv4_subnet": "10.253.0.0/24",
            "virtual_gateway_ipv4_enabled": True,
            "virtual_gateway_ipv4": "10.253.0.1",
            "bound_to": [{"system_id": bind_target, "vlan_id": vlan}],
            "create_policy_tagged": tagged,
            "create_policy_untagged": False,
        },
    )
    vn_id = created.get("id")
    assert vn_id
    live.owned_vn_ids.add(vn_id)
    return vn_id, vlan, vni


def _delete_created_system(live, label, external=False):
    system_id, _ = live.register_system(label, external=external)
    links = live.wait_for(
        lambda: live.physical_links_for_label(label),
        f"physical links for {label}",
    )
    assert all(link["id"].endswith(tuple(f"[{i}]" for i in range(1, 10))) for link in links)
    live.cleanup_system(system_id)


def _select_ports(ports, count, same_leaf=False, different_leaf=False):
    if same_leaf:
        for leaf in sorted({p["system_id"] for p in ports}):
            selected = [p for p in ports if p["system_id"] == leaf]
            if len(selected) >= count:
                return selected[:count]
    if different_leaf:
        selected = []
        for leaf in sorted({p["system_id"] for p in ports}):
            candidate = next(p for p in ports if p["system_id"] == leaf)
            selected.append(candidate)
            if len(selected) == count:
                return selected
    return ports[:count]


def _csv_text(rows):
    fields = [
        "type", "action", "label", "vrf_name", "vni_id", "routing_zone", "vlan_id",
        "ipv4_subnet", "ipv4_gateway", "leafs", "create_ct_tagged",
        "ct_label", "vn_label", "leaf", "interface", "used",
        "system_class", "connection_type", "lag_mode", "hostname",
        "logical_device", "interfaces", "op_states", "state",
    ]
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return output.getvalue()


def test_01_connectivity_and_catalog(live):
    blueprints = live.get("/blueprints").get("items") or []
    assert any((bp or {}).get("id") == live.blueprint_id for bp in blueprints)
    status = live.get(f"/blueprints/{live.blueprint_id}/diff-status")
    assert status.get("staging_version") is not None

    devices = monitor.fetch_approved_logical_devices(live.session)
    assert [(d["id"], d["speed"], d["link_count"]) for d in devices] == [
        ("AOS-1x1-1", "1G", 1),
        ("AOS-2x1-1", "1G", 2),
        ("AOS-1x10-1", "10G", 1),
        ("AOS-2x10-1", "10G", 2),
    ]

    one_g = monitor.discover_add_ports(live.session, live.blueprint_id, "1G")
    ten_g = monitor.discover_add_ports(live.session, live.blueprint_id, "10G")
    one_by_phys = {(p["system_id"], p["port_id"]): p for p in one_g}
    ten_by_phys = {(p["system_id"], p["port_id"]): p for p in ten_g}
    common = sorted(set(one_by_phys) & set(ten_by_phys))
    assert common, "Pilot has no QFX5120-48T port offering both 1G and 10G"
    sample = common[0]
    assert one_by_phys[sample]["if_name"].startswith("xe-")
    assert ten_by_phys[sample]["if_name"].startswith("xe-")
    assert one_by_phys[sample]["transformation_id"] != ten_by_phys[sample]["transformation_id"]


def test_02_routing_zone_virtual_network_and_ct(live):
    rz_label = live.label("rz")
    vn_label = live.label("vn")
    rz_id = _create_rz(live, rz_label)
    try:
        live.wait_for(lambda: live.find_rz(rz_label), f"RZ {rz_label}")
        live.patch(
            f"/blueprints/{live.blueprint_id}/security-zones/{rz_id}",
            {"vrf_description": "pilot integration test"},
        )
        rz = live.wait_for(
            lambda: (
                live.find_rz(rz_label)
                if live.find_rz(rz_label)
                and (live.find_rz(rz_label)[1].get("vrf_description") or "")
                == "pilot integration test"
                else None
            ),
            "RZ patch readback",
        )
        assert rz[0] == rz_id

        bind_target = next(
            t
            for t in monitor.discover_vn_bind_targets(live.session, live.blueprint_id)
            if t["type"] == "redundancy_group"
        )
        vn_id, vlan, _ = _create_vn(
            live, vn_label, rz_id, bind_target["id"], tagged=True
        )
        vn = live.wait_for(
            lambda: (
                live.find_vn(vn_label)[1]
                if live.find_vn(vn_label)
                and live.find_vn(vn_label)[1].get("ipv4_subnet") == "10.253.0.0/24"
                else None
            ),
            f"VN {vn_label} instance fields",
        )
        assert vn["ipv4_subnet"] == "10.253.0.0/24"
        assert vn["virtual_gateway_ipv4"] == "10.253.0.1"
        assert vn["bound_to"][0]["vlan_id"] == vlan

        new_vlan = live.free_vlan()
        live.patch(
            f"/blueprints/{live.blueprint_id}/virtual-networks/{vn_id}",
            {"bound_to": [{"system_id": bind_target["id"], "vlan_id": new_vlan}]},
        )
        live.wait_for(
            lambda: (
                live.find_vn(vn_label)
                if live.find_vn(vn_label)[1]["bound_to"][0]["vlan_id"] == new_vlan
                else None
            ),
            "VN VLAN patch readback",
        )

        ct_label = f"Tagged VxLAN '{vn_label}'"
        ct = live.wait_for(lambda: live.find_ct(ct_label), f"CT {ct_label}", timeout=20)
        policy_id = ct["id"]
        live.owned_ct_ids.add(policy_id)
        raw = live.get(
            f"/blueprints/{live.blueprint_id}/endpoint-policies/{policy_id}/application-points"
        )
        points = []
        monitor._walk_ct_app_points(
            raw.get("application_points") or {}, policy_id, "", points
        )
        point = next(p for p in points if p["interface_id"] and not p["used"])
        body = {
            "application_points": [
                {
                    "id": point["interface_id"],
                    "policies": [{"policy": policy_id, "used": True}],
                }
            ]
        }
        live.patch(f"/blueprints/{live.blueprint_id}/obj-policy-batch-apply", body)
        body["application_points"][0]["policies"][0]["used"] = False
        live.patch(f"/blueprints/{live.blueprint_id}/obj-policy-batch-apply", body)
        client = monitor.app.test_client()
        delete_rows = [
            {"type": "ct_assign", "action": "delete", "ct_label": ct_label},
            {"type": "virtual_network", "action": "delete", "label": vn_label},
            {"type": "routing_zone", "action": "delete", "label": rz_label},
        ]
        deleted = client.post(
            f"/api/pods/{live.pod_id}/blueprints/{live.blueprint_id}/bulk-import",
            json={"csv": _csv_text(delete_rows), "dry_run": False},
        )
        assert deleted.status_code == 200
        delete_data = deleted.get_json()
        assert delete_data["total"] == 3, delete_data
        assert delete_data["errors"] == 0, delete_data
        live.wait_for(lambda: live.find_ct(ct_label) is None, f"CT {ct_label} deletion")
        live.wait_for(lambda: live.find_vn(vn_label) is None, f"VN {vn_label} deletion")
        live.wait_for(lambda: live.find_rz(rz_label) is None, f"RZ {rz_label} deletion")
        live.owned_ct_ids.discard(policy_id)
        live.owned_vn_ids.discard(vn_id)
        live.owned_rz_ids.discard(rz_id)
    finally:
        live.cleanup_all()


def test_03_add_port_single_lag_esi_and_validation(live):
    ports = monitor.discover_add_ports(live.session, live.blueprint_id, "10G")
    assert len(ports) >= 8

    invalid_port = ports[0]
    with pytest.raises(ValueError, match="requires exactly 2"):
        monitor.create_add_port_system(
            live.session, live.blueprint_id, "internal", live.label("bad-count"),
            "bad-count", "AOS-2x10-1", [_link(invalid_port)]
        )
    with pytest.raises(ValueError, match="operation_state"):
        monitor.create_add_port_system(
            live.session, live.blueprint_id, "internal", live.label("bad-state"),
            "bad-state", "AOS-1x10-1", [_link(invalid_port, "invalid")]
        )
    with pytest.raises(ValueError, match="selected more than once"):
        monitor.create_add_port_system(
            live.session, live.blueprint_id, "internal", live.label("duplicate"),
            "duplicate", "AOS-2x10-1", [_link(invalid_port), _link(invalid_port)]
        )

    different_leaf = _select_ports(ports, 2, different_leaf=True)
    assert len(different_leaf) == 2
    with pytest.raises(ValueError, match="LAG links must all be on the same leaf"):
        monitor.create_add_port_system(
            live.session, live.blueprint_id, "internal", live.label("bad-lag"),
            "bad-lag", "AOS-2x10-1", [_link(p) for p in different_leaf],
            connection_type="lag", lag_mode="lacp_active"
        )
    same_leaf = _select_ports(ports, 2, same_leaf=True)
    with pytest.raises(ValueError, match="ESI needs one link on each leaf"):
        monitor.create_add_port_system(
            live.session, live.blueprint_id, "internal", live.label("bad-esi"),
            "bad-esi", "AOS-2x10-1", [_link(p) for p in same_leaf],
            connection_type="esi", lag_mode="lacp_active"
        )

    racks = {}
    for port in ports:
        racks.setdefault(port["rack_id"], []).append(port)
    if len(racks) >= 2:
        cross_rack = [next(iter(group)) for group in list(racks.values())[:2]]
        with pytest.raises(ValueError, match="same rack"):
            monitor.create_add_port_system(
                live.session, live.blueprint_id, "internal", live.label("bad-rack"),
                "bad-rack", "AOS-2x10-1", [_link(p) for p in cross_rack]
            )

    scenarios = [
        ("internal-single", "internal", "AOS-1x10-1", "single", None),
        ("external-single", "external", "AOS-1x10-1", "single", None),
        ("lag", "internal", "AOS-2x10-1", "lag", "lacp_active"),
        ("esi", "internal", "AOS-2x10-1", "esi", "lacp_active"),
    ]
    for suffix, system_class, ld_id, connection_type, lag_mode in scenarios:
        current = monitor.discover_add_ports(live.session, live.blueprint_id, "10G")
        if connection_type == "lag":
            selected = _select_ports(current, 2, same_leaf=True)
        elif connection_type == "esi":
            rg_map = monitor.leaf_redundancy_map(live.session, live.blueprint_id)
            pair = None
            for rg in sorted(set(rg_map.values())):
                members = [sid for sid, value in rg_map.items() if value == rg]
                candidate = [
                    next((p for p in current if p["system_id"] == sid), None)
                    for sid in members
                ]
                if len(candidate) == 2 and all(candidate):
                    pair = candidate
                    break
            assert pair, "No free ESI-compatible pair on pilot"
            selected = pair
        else:
            selected = current[:1]

        label = live.label(suffix)
        monitor.create_add_port_system(
            live.session, live.blueprint_id, system_class, label,
            _hostname(live, suffix.replace("-", "")),
            ld_id, [_link(p) for p in selected],
            connection_type=connection_type, lag_mode=lag_mode,
        )
        _delete_created_system(live, label, external=system_class == "external")


def test_04_interface_state_restore(live):
    port = monitor.discover_add_ports(live.session, live.blueprint_id, "10G")[0]
    label = live.label("state")
    monitor.create_add_port_system(
        live.session,
        live.blueprint_id,
        "internal",
        label,
        _hostname(live, "state"),
        "AOS-1x10-1",
        [_link(port)],
    )
    system_id, _ = live.register_system(label, external=False)
    interface = live.wait_for(
        lambda: next(
            (
                item
                for item in _graph_interfaces(live, port["system_id"])
                if item.get("if_name") == port["if_name"]
            ),
            None,
        ),
        f"temporary interface {port['if_name']}",
    )
    interface_id = interface["id"]
    try:
        live.patch(
            f"/blueprints/{live.blueprint_id}/interface-operation-state",
            {"interfaces": {interface_id: "admin_down"}},
        )
        live.wait_for(
            lambda: _interface_state(live, port["system_id"], port["if_name"])
            == "admin_down",
            f"{port['if_name']} state admin_down",
        )
        live.patch(
            f"/blueprints/{live.blueprint_id}/interface-operation-state",
            {"interfaces": {interface_id: "up"}},
        )
        live.wait_for(
            lambda: _interface_state(live, port["system_id"], port["if_name"]) == "up",
            f"{port['if_name']} state up",
        )
    finally:
        live.cleanup_system(system_id)


def _interface_state(live, system_id, if_name):
    for interface in _graph_interfaces(live, system_id):
        if interface.get("if_name") == if_name:
            return (interface.get("operation_state") or "up").lower()
    return None


def test_05_bulk_import_dry_run_and_apply_all_types(live):
    bind_target = next(
        t
        for t in monitor.discover_vn_bind_targets(live.session, live.blueprint_id)
        if t["type"] == "redundancy_group"
    )
    free_port = monitor.discover_add_ports(live.session, live.blueprint_id, "10G")[0]
    existing_ct = next(
        p for p in live.endpoint_policies() if (p or {}).get("visible") and p.get("label")
    )
    ct_point = _ct_candidate(live, existing_ct["id"])
    state_port = _state_candidate(live)

    dry_label = live.label("bulk-dry")
    dry_rows = [
        {"type": "routing_zone", "label": dry_label, "vrf_name": "dryrun"},
        {
            "type": "virtual_network", "label": f"{dry_label}-vn",
            "routing_zone": "APP_VRF", "vlan_id": live.free_vlan(),
            "leafs": bind_target["label"],
        },
        {
            "type": "ct_assign", "ct_label": existing_ct["label"],
            "leaf": ct_point["leaf_label"], "interface": ct_point["if_name"],
            "used": "false",
        },
        {
            "type": "add_port", "system_class": "internal",
            "connection_type": "single", "label": f"{dry_label}-srv",
            "hostname": _hostname(live, "dry"), "logical_device": "AOS-1x10-1",
            "leafs": free_port["leaf_label"], "interfaces": free_port["if_name"],
            "op_states": "up",
        },
        {
            "type": "interface_state", "leaf": state_port["leaf_label"],
            "interface": state_port["if_name"], "state": "up",
        },
        {"type": "ct_delete", "ct_label": existing_ct["label"]},
    ]
    client = monitor.app.test_client()
    dry = client.post(
        f"/api/pods/{live.pod_id}/blueprints/{live.blueprint_id}/bulk-import",
        json={"csv": _csv_text(dry_rows), "dry_run": True},
    )
    assert dry.status_code == 200
    dry_data = dry.get_json()
    assert dry_data["dry_run"] is True
    assert dry_data["total"] == 6
    assert dry_data["errors"] == 0
    assert not live.find_rz(dry_label)

    prefix = live.label("bulk")
    rz_label = f"{prefix}-rz"
    vn_label = f"{prefix}-vn"
    system_label = f"{prefix}-srv"
    live.owned_labels.update({rz_label, vn_label, system_label})
    rz_vni, vn_vni = live.free_vnis(2)
    apply_rows = [
        {
            "type": "routing_zone", "label": rz_label, "vrf_name": "bulkpilot",
            "vni_id": rz_vni,
        },
        {
            "type": "virtual_network", "label": vn_label,
            "routing_zone": rz_label, "vni_id": vn_vni,
            "vlan_id": live.free_vlan(), "ipv4_subnet": "10.254.0.0/24",
            "ipv4_gateway": "10.254.0.1", "leafs": bind_target["label"],
            "create_ct_tagged": "true",
        },
        {
            "type": "ct_assign", "vn_label": vn_label,
            "leaf": ct_point["leaf_label"], "interface": ct_point["if_name"],
            "used": "true",
        },
        {
            "type": "add_port", "system_class": "internal",
            "connection_type": "single", "label": system_label,
            "hostname": _hostname(live, "bulk"), "logical_device": "AOS-1x10-1",
            "leafs": free_port["leaf_label"], "interfaces": free_port["if_name"],
            "op_states": "up",
        },
        {
            "type": "interface_state", "leaf": free_port["leaf_label"],
            "interface": free_port["if_name"], "state": "admin_down",
        },
        {"type": "ct_delete", "vn_label": vn_label},
    ]
    try:
        applied = client.post(
            f"/api/pods/{live.pod_id}/blueprints/{live.blueprint_id}/bulk-import",
            json={"csv": _csv_text(apply_rows), "dry_run": False},
        )
        assert applied.status_code == 200
        data = applied.get_json()
        assert data["total"] == 6, data
        assert data["errors"] == 0, data

        rz_id, _ = live.wait_for(lambda: live.find_rz(rz_label), f"bulk RZ {rz_label}")
        live.owned_rz_ids.add(rz_id)
        vn_id, _ = live.wait_for(lambda: live.find_vn(vn_label), f"bulk VN {vn_label}")
        live.owned_vn_ids.add(vn_id)
        system_id, _ = live.register_system(system_label, external=False)
        assert live.physical_links_for_label(system_label)
        live.wait_for(
            lambda: live.find_ct(f"Tagged VxLAN '{vn_label}'") is None,
            f"bulk CT for {vn_label} cleanup",
        )
    finally:
        live.cleanup_all()
