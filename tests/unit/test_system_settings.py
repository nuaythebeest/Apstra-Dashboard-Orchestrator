import copy
import json

import pytest
from flask import Flask

from services.system_settings import (Manager, SettingsError, Store, config_paths, effective,
    normalize, public_template, redact_config, register, render, service_conflict, validate_assignments)


class FakeApstra:
    """Strict in-memory API double. Unexpected calls fail instead of contacting a lab."""
    def __init__(self):
        self.nodes = {"leaf1": {"label": "Leaf1", "role": "leaf", "system_id": "SER1"},
                      "leaf2": {"label": "Leaf2", "role": "leaf", "system_id": "SER2"}}
        self.configlets = {}
        self.catalog = {}
        self.calls = []
        self.version = 10
        self.fail = None
        self.native = "system { host-name lab; }"

    def get(self, path):
        if path.endswith("/nodes?node_type=system"):
            return {"nodes": copy.deepcopy(self.nodes)}
        if path == "/design/configlets":
            return {"items": [dict(copy.deepcopy(v), id=k) for k,v in self.catalog.items()]}
        if path.endswith("/configlets"):
            return {"items": [dict(copy.deepcopy(v), id=k) for k,v in self.configlets.items()]}
        if path.endswith("/diff-status"):
            return {"staging_version": self.version, "deployed_version": 10}
        if path.endswith("/config-rendering"):
            node_id = path.split("/")[-2]
            sid = self.nodes[node_id]["system_id"]
            config = self.native
            for item in self.configlets.values():
                condition = item["condition"]
                ids = json.loads(condition[condition.rfind("["):])
                matches = "system_id" not in condition or (sid not in ids if "not in" in condition else sid in ids)
                if matches:
                    # Render a hierarchical base plus managed groups as flat config.
                    config = "set system host-name lab\n" + "\n".join(g["template_text"] for g in item["configlet"]["generators"])
            return {"config": config}
        raise AssertionError("Unexpected GET " + path)

    def _write(self, method, path, body):
        self.calls.append((method, path, copy.deepcopy(body)))
        if self.fail and self.fail in path:
            raise RuntimeError("simulated upstream error with secret")
        collection = self.catalog if path.startswith("/design/") else self.configlets
        if method == "POST":
            key = "id-" + str(len(collection) + 1)
            collection[key] = copy.deepcopy(body)
            self.version += path.startswith("/blueprints/")
            return {"id": key}
        key = path.split("/")[-1]
        if method == "DELETE":
            del collection[key]
        else:
            collection[key] = copy.deepcopy(body)
        self.version += path.startswith("/blueprints/")
        return {}

    def post(self, path, body):
        if path.endswith("/qe"):
            return {"items": []}
        return self._write("POST", path, body)
    def put(self, path, body): return self._write("PUT", path, body)


def ntp(scope="default", switches=None, name="NTP Standard"):
    return normalize({"name": name, "service": "ntp", "scope": scope,
                      "switch_ids": switches or [], "values": {"servers": ["10.0.0.10"]}})


def test_inheritance_is_per_service_and_specific_replaces_default():
    default, override = ntp(), ntp("specific", ["leaf1"], "NTP Leaf1")
    switches = [{"id": "leaf1"}, {"id": "leaf2"}]
    mapping = effective([default, override], switches)
    assert mapping["leaf1"]["ntp"]["id"] == override["id"]
    assert mapping["leaf2"]["ntp"]["id"] == default["id"]
    override["scope"] = "none"
    assert effective([default, override], switches)["leaf1"]["ntp"]["source"] == "Default"


def test_overlap_and_multiple_defaults_rejected():
    with pytest.raises(SettingsError): validate_assignments([ntp(), ntp()])
    with pytest.raises(SettingsError): validate_assignments([ntp("specific", ["leaf1"]), ntp("specific", ["leaf1"])])


@pytest.mark.parametrize("bad", ['1.1.1.1\nset system host-name bad', '{{password}}', '10.0.0.1;delete system', '"bad"'])
def test_cli_injection_rejected(bad):
    with pytest.raises(SettingsError):
        normalize({"name": "bad", "service": "ntp", "values": {"servers": [bad]}})


def test_ntp_renderer_uses_bare_ip_address_syntax():
    text, _ = render(ntp(), "alm_test")

    assert 'system ntp server 10.0.0.10' in text
    assert 'system ntp server "10.0.0.10"' not in text


def test_ntp_renderer_resolves_hostname_before_staging(monkeypatch):
    item = normalize({"name": "KU NTP", "service": "ntp", "scope": "default",
                      "values": {"servers": ["ntp.ku.ac.th"]}})
    monkeypatch.setattr("services.system_settings.socket.getaddrinfo", lambda *args, **kwargs: [
        (2, 2, 17, "", ("158.108.212.149", 123)),
        (2, 2, 17, "", ("158.108.212.148", 123)),
    ])

    text, _ = render(item, "alm_test")

    assert 'system ntp server 158.108.212.149' in text
    assert 'system ntp server 158.108.212.148' in text
    assert 'ntp.ku.ac.th' not in text


def test_ntp_fqdn_delivery_preserves_hostname_in_junos_config():
    item = normalize({"name": "KU NTP", "service": "ntp", "scope": "default",
                      "values": {"servers": ["ntp.ku.ac.th"], "hostname_mode": "fqdn"}})

    text, _ = render(item, "alm_test")

    assert 'system ntp server ntp.ku.ac.th' in text
    assert 'system ntp server "ntp.ku.ac.th"' not in text


def test_dns_template_renders_literal_name_servers():
    item = normalize({"name": "Campus DNS", "service": "dns", "scope": "default",
                      "values": {"servers": ["10.20.30.53", "2001:db8::53"]}})

    text, _ = render(item, "alm_test")

    assert 'system name-server 10.20.30.53' in text
    assert 'system name-server 2001:db8::53' in text


def test_secrets_never_read_back_and_survive_blank_edit(tmp_path):
    item = normalize({"name": "snmp", "service": "snmp", "values": {"version": "v3", "username": "monitor", "auth_password": "Authpass123", "privacy_password": "Privpass123"}})
    public = public_template(item)
    assert "Authpass123" not in json.dumps(public)
    assert public["values"]["auth_password_set"] is True
    changed = normalize(dict(public, values=dict(public["values"], auth_password="", privacy_password="")), item)
    assert changed["values"]["auth_password"] == "Authpass123"
    store = Store(tmp_path)
    store.save("scope", {"secret": "Authpass123"})
    assert b"Authpass123" not in (tmp_path / "settings.sqlite3").read_bytes()
    assert store.load("scope")["secret"] == "Authpass123"
    text, negation = render(item, "alm_test")
    assert "security-level privacy read-view alm_test" in text
    assert "Authpass123" not in redact_config(text)
    assert negation == ""


def test_snmp_secret_is_revealed_only_by_explicit_template_endpoint(tmp_path):
    app = Flask(__name__); session = FakeApstra(); register(app, lambda pod: session, tmp_path)
    client = app.test_client(); base = "/api/pods/p/blueprints/b/system-settings"
    saved = client.post(base + "/templates", json={
        "name": "SNMP", "service": "snmp", "scope": "none", "switch_ids": [], "revision": 0,
        "values": {"version": "v2c", "community": "RevealOnly", "clients": ["10.0.0.0/24"]},
    })
    template_id = saved.json["template"]["id"]

    assert "RevealOnly" not in client.get(base).text
    revealed = client.post(base + "/templates/" + template_id + "/secrets")

    assert revealed.status_code == 200
    assert revealed.json == {"secrets": {"community": "RevealOnly"}}


def test_unmanaged_conflict_and_owned_group_detection():
    paths = config_paths('system { host-name leaf1; ntp { server 10.0.0.1; } }')
    assert service_conflict(paths, ntp(), set())


def test_mixed_hierarchy_and_set_based_generator_output():
    paths=config_paths('system { host-name leaf1; ntp { server 10.0.0.1; } }\ndelete groups old\nset groups alm_test snmp view test oid .1 include\nset apply-groups alm_test')
    assert ['system','host-name','leaf1'] in paths
    assert service_conflict(paths, ntp(), {'alm_test'})
    assert ['apply-groups','alm_test'] in paths


def test_apstra_section_markers_and_quoted_braces():
    paths=config_paths('system { host-name leaf1; login { message "{;#}"; } }\n------BEGIN SECTION CONFIGLETS------\n------BEGIN SECTION SET AND DELETE BASED CONFIGLETS------\ndelete forwarding-options dhcp-relay\n')
    assert ['system','host-name','leaf1'] in paths
    assert ['system','login','message','{;#}'] in paths
    paths = config_paths('groups { alm_test { system { ntp { server 10.0.0.1; } } } } system { host-name leaf1; }')
    assert not service_conflict(paths, ntp(), {"alm_test"})
    assert service_conflict(paths, ntp(), set())


def test_preview_no_writes_apply_readback_and_repeat_no_duplicates(tmp_path):
    store, session = Store(tmp_path), FakeApstra()
    state = store.load("s")
    item = ntp();state["templates"] = [item]
    manager = Manager(store, session)
    plan = manager.plan("s", state, "bp", item["id"])
    assert not session.calls and not plan["conflicts"]
    assert len(plan["affected"]) == 2
    assert 'not in []' not in plan['operations'][0]['payload']['condition']
    manager.apply("s", state, "bp", plan)
    assert len(session.configlets) == len(session.catalog) == 1
    session.calls.clear()
    again = manager.plan("s", state, "bp", item["id"])
    assert again["operations"][0]["action"] == "unchanged"
    manager.apply("s", state, "bp", again)
    assert session.calls == []
    assert not state.get("last_error")


def test_remove_override_restores_default_and_keeps_catalog(tmp_path):
    store, session = Store(tmp_path), FakeApstra()
    state = store.load("s");default, override = ntp(), ntp("specific", ["leaf1"])
    state["templates"] = [default, override]
    manager = Manager(store, session)
    for item in (default, override):
        manager.apply("s", state, "bp", manager.plan("s", state, "bp", item["id"]))
    plan = manager.plan("s", state, "bp", override["id"], remove=True)
    assert not plan["conflicts"]
    assert plan["effective"]["leaf1"]["ntp"]["id"] == default["id"]
    manager.apply("s", state, "bp", plan)
    assert len(session.configlets) == 1 and len(session.catalog) == 2
    override['scope']='specific';override['switch_ids']=['leaf1']
    restored=manager.plan('s',state,'bp',override['id'])
    assert not restored['conflicts']


def test_external_catalog_change_blocks_preview(tmp_path):
    store,session=Store(tmp_path),FakeApstra()
    state=store.load('s');item=ntp();state['templates']=[item]
    manager=Manager(store,session)
    manager.apply('s',state,'bp',manager.plan('s',state,'bp',item['id']))
    next(iter(session.catalog.values()))['generators'][0]['template_text']='set system host-name changed'
    assert any('catalog' in c for c in manager.plan('s',state,'bp',item['id'])['conflicts'])


def test_partial_failure_is_persisted_and_retry_recovers_catalog(tmp_path):
    store, session = Store(tmp_path), FakeApstra()
    state = store.load("s");item=ntp();state["templates"]=[item]
    manager=Manager(store, session)
    plan=manager.plan("s", state, "bp", item["id"])
    session.fail="/blueprints/bp/configlets"
    with pytest.raises(SettingsError, match="Partial Apply"):
        manager.apply("s", state, "bp", plan)
    assert store.load("s")["last_error"]
    assert len(session.catalog) == 1
    session.fail=None
    plan=manager.plan("s", state, "bp", item["id"])
    assert not plan["conflicts"]
    manager.apply("s", state, "bp", plan)
    assert len(session.catalog) == len(session.configlets) == 1


def test_routes_require_current_preview_and_redact_secrets(tmp_path):
    app=Flask(__name__);session=FakeApstra()
    register(app, lambda pod: session, tmp_path)
    client=app.test_client();base='/api/pods/p/blueprints/b/system-settings'
    saved=client.post(base+'/templates',json={"name":"SNMP","service":"snmp","scope":"default","revision":0,"values":{"version":"v2c","community":"SecretCommunity","clients":["10.0.0.0/24"]}})
    assert saved.status_code==200
    assert 'SecretCommunity' not in saved.text
    tid=saved.json['template']['id']
    assert client.post(base+'/templates/'+tid+'/apply',json={}).status_code==409
    preview=client.post(base+'/templates/'+tid+'/preview',json={})
    assert preview.status_code==200 and not session.calls
    assert 'SecretCommunity' not in preview.text
    session.version+=1
    assert client.post(base+'/templates/'+tid+'/apply',json={'token':preview.json['token']}).status_code==409
    assert not session.calls
    preview=client.post(base+'/templates/'+tid+'/preview',json={})
    assert client.post(base+'/templates/'+tid+'/apply',json={'token':preview.json['token']}).status_code==200
    listing=client.get(base)
    assert listing.json['templates'][0]['status']=='staged'
    assert 'SecretCommunity' not in listing.text
    assert client.get('/api/pods/p/blueprints/other/system-settings').json['templates']==[]
