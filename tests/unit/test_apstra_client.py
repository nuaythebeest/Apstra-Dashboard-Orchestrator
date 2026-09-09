from apstra_client import load_pods


def test_load_pods_allows_an_empty_runtime_inventory(tmp_path):
    assert load_pods(tmp_path / "pods.yaml") == []
