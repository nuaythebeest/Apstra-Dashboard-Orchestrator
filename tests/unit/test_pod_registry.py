import json

import app as monitor
from services.pod_registry import PodRegistry


def test_runtime_cluster_is_encrypted_and_never_written_to_yaml(tmp_path):
    registry = PodRegistry(tmp_path)
    saved = registry.add({
        "host": "https://apstra.example.test/",
        "username": "admin",
        "password": "NeverInYaml123!",
    })

    assert saved["host"] == "https://apstra.example.test"
    assert saved["name"] == "apstra.example.test"
    assert saved["id"].startswith("cluster-")
    assert registry.pods()[0]["password"] == "NeverInYaml123!"
    assert b"NeverInYaml123!" not in (tmp_path / "pods.sqlite3").read_bytes()
    assert registry.public(saved) == {"id": saved["id"], "name": "apstra.example.test", "host": "https://apstra.example.test", "source": "runtime"}


def test_runtime_cluster_normalizes_api_suffix_and_rejects_unsafe_url(tmp_path):
    registry = PodRegistry(tmp_path)
    saved = registry.add({"name": "Lab Two", "host": "https://lab.example.test/api/", "username": "admin", "password": "pw"})

    assert saved["host"] == "https://lab.example.test"
    assert saved["name"] == "Lab Two"
    for host in ("ftp://lab.example.test", "https://user:pw@lab.example.test", "https://lab.example.test/other"):
        try:
            registry.prepare({"host": host, "username": "admin", "password": "pw"})
        except ValueError:
            pass
        else:
            raise AssertionError("unsafe host accepted: " + host)


def test_runtime_cluster_can_be_removed_from_encrypted_registry(tmp_path):
    registry = PodRegistry(tmp_path)
    saved = registry.add({"host": "https://remove.example.test", "username": "admin", "password": "pw"})
    assert registry.remove(saved["id"]) is True
    assert registry.get(saved["id"]) is None
    assert registry.remove(saved["id"]) is False


def test_add_cluster_api_authenticates_discovers_then_persists(monkeypatch, tmp_path):
    created = []

    class ConnectedSession:
        def __init__(self, pod, verify):
            self.pod = pod
            self.connected = True
            created.append(self)

        def get(self, path):
            assert path == "/blueprints"
            return {"items": []}

    runtime_pods = []
    monkeypatch.setattr(monitor, "PODS", runtime_pods)
    monkeypatch.setattr(monitor.session_pool, "pods", runtime_pods)
    monkeypatch.setattr(monitor.session_pool, "sessions", {})
    monkeypatch.setattr(monitor, "pod_registry", PodRegistry(tmp_path))
    monkeypatch.setattr(monitor, "ApstraSession", ConnectedSession)

    response = monitor.app.test_client().post("/api/pods", json={
        "name": "New Lab",
        "host": "https://new.example.test/api",
        "username": "admin",
        "password": "not-in-response-or-storage",
    })

    assert response.status_code == 201
    assert response.json["state"] == "connected"
    assert response.json["pod"]["name"] == "New Lab"
    assert response.json["pod"]["host"] == "https://new.example.test"
    assert response.json["pod"]["source"] == "runtime"
    assert len(created) == 1
    assert runtime_pods[0]["password"] == "not-in-response-or-storage"
    assert b"not-in-response-or-storage" not in (tmp_path / "pods.sqlite3").read_bytes()
    duplicate = monitor.app.test_client().post("/api/pods", json={
        "host": "https://new.example.test/",
        "username": "admin",
        "password": "another-password",
    })
    assert duplicate.status_code == 409
    deleted = monitor.app.test_client().delete("/api/pods/" + response.json["pod"]["id"])
    assert deleted.status_code == 200
    assert deleted.json["deleted"]["id"] == response.json["pod"]["id"]
    assert runtime_pods == []
    assert monitor.pod_registry.pods() == []
