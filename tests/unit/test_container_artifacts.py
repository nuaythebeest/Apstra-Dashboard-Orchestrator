from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]


def test_container_artifacts_keep_runtime_state_outside_the_image():
    dockerfile = (ROOT / "Dockerfile").read_text()
    compose = yaml.safe_load((ROOT / "compose.yaml").read_text())
    bootstrap = yaml.safe_load((ROOT / "compose.bootstrap.yaml").read_text())
    env_example = (ROOT / ".env.example").read_text()

    assert "USER app" in dockerfile
    assert 'VOLUME ["/data"]' in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert compose["services"]["dashboard"]["volumes"] == ["apstra_dashboard_data:/data"]
    assert compose["services"]["dashboard"]["environment"]["APSTRA_VERIFY"] == "${APSTRA_VERIFY:-true}"
    assert "./pods.yaml:/data/pods.yaml:ro" in bootstrap["services"]["dashboard"]["volumes"]
    assert "APP_TOKEN=" in env_example


def test_dockerignore_excludes_local_credentials_and_runtime_data():
    ignored = (ROOT / ".dockerignore").read_text().splitlines()
    for entry in ("pods.yaml", ".pod_registry/", ".system_settings/", ".env", ".app_token"):
        assert entry in ignored
