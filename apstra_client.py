import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests
import yaml


def load_pods(pods_config):
    path = Path(pods_config)
    if not path.exists():
        return []
    with path.open() as f:
        cfg = yaml.safe_load(f) or {}
    return cfg.get("pods", [])


class ApstraSession:
    """
    Supports two auth modes:
      1. Token mode  — set `token` in pods.yaml  (recommended, no password stored)
      2. Login mode  — set `username` + `password` in pods.yaml (auto re-login on expiry)
    """

    def __init__(self, pod: dict, verify=True):
        self.pod_id = pod["id"]
        self.pod_name = pod["name"]
        self.host = pod["host"]
        self.username = pod.get("username", "")
        self.password = pod.get("password", "")
        self._token = pod.get("token", "")
        self._token_mode = bool(self._token)

        host = self.host.rstrip("/")
        if host.endswith("/api"):
            host = host[:-4]
        self.base_url = f"{host}/api" if host.startswith("http") else f"https://{host}/api"

        self._lock = threading.Lock()
        self._session = requests.Session()
        self._session.verify = verify
        self.connected = False
        self.error = None

        if self._token_mode:
            self._apply_token(self._token)
        else:
            self._login()

    def _apply_token(self, token: str):
        self._session.headers.update({
            "AuthToken": token,
            "Content-Type": "application/json",
        })
        self.connected = True
        self.error = None

    def _login(self):
        """Username/password login — obtains a fresh JWT."""
        try:
            r = self._session.post(
                f"{self.base_url}/user/login",
                json={"username": self.username, "password": self.password},
                timeout=10,
            )
            if r.status_code != 201:
                raise ConnectionError(f"HTTP {r.status_code}: {r.text[:200]}")
            self._apply_token(r.json()["token"])
        except Exception as e:
            self.connected = False
            self.error = str(e)

    def get(self, path):
        with self._lock:
            if not self.connected and not self._token_mode:
                self._login()
            r = self._session.get(f"{self.base_url}{path}", timeout=15)
            if r.status_code == 401:
                if self._token_mode:
                    self.connected = False
                    self.error = "Token expired or invalid — update token in pods.yaml"
                    raise ConnectionError(self.error)
                self._login()
                r = self._session.get(f"{self.base_url}{path}", timeout=15)
            r.raise_for_status()
            return r.json()

    def _write(self, method, path, json_body):
        with self._lock:
            if not self.connected and not self._token_mode:
                self._login()
            r = self._session.request(method, f"{self.base_url}{path}", json=json_body, timeout=30)
            if r.status_code == 401:
                if self._token_mode:
                    self.connected = False
                    self.error = "Token expired or invalid — update token in pods.yaml"
                    raise ConnectionError(self.error)
                self._login()
                r = self._session.request(method, f"{self.base_url}{path}", json=json_body, timeout=30)
            if not r.ok:
                raise requests.HTTPError(f"HTTP {r.status_code}: {r.text[:500]}", response=r)
            return r.json() if r.content else {}

    def post(self, path, json):
        return self._write("POST", path, json)

    def put(self, path, json):
        return self._write("PUT", path, json)

    def patch(self, path, json):
        return self._write("PATCH", path, json)


class ApstraSessionPool:
    def __init__(self, pods, max_workers, verify=True):
        self.pods = pods
        self.max_workers = max_workers
        self.verify = verify
        self.sessions = {}
        self._lock = threading.Lock()

    def get_session(self, pod_id: str) -> ApstraSession:
        with self._lock:
            if pod_id not in self.sessions:
                pod = next((p for p in self.pods if p["id"] == pod_id), None)
                if not pod:
                    raise ValueError(f"Unknown pod_id: {pod_id}")
                self.sessions[pod_id] = ApstraSession(pod, verify=self.verify)
            return self.sessions[pod_id]

    def init_sessions(self):
        def _init(pod):
            self.get_session(pod["id"])

        with ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            list(ex.map(_init, self.pods))

    def add_authenticated_session(self, pod, session):
        """Make a pre-authenticated runtime cluster immediately available."""
        with self._lock:
            if any(item["id"] == pod["id"] for item in self.pods):
                raise ValueError("Cluster ID already exists")
            self.pods.append(pod)
            self.sessions[pod["id"]] = session

    def remove_session(self, pod_id):
        """Forget a UI-managed cluster without making any Apstra API request."""
        with self._lock:
            known = next((pod for pod in self.pods if pod["id"] == pod_id), None)
            if not known:
                return False
            self.pods[:] = [pod for pod in self.pods if pod["id"] != pod_id]
            self.sessions.pop(pod_id, None)
            return True


def safe_get(session, path, fallback=None):
    try:
        return session.get(path)
    except Exception:
        return fallback if fallback is not None else {}


def as_items(data):
    if isinstance(data, dict):
        if isinstance(data.get("items"), list):
            return data.get("items") or []
        if isinstance(data.get("items"), dict):
            return list((data.get("items") or {}).values())
        if isinstance(data.get("data"), list):
            return data.get("data") or []
    if isinstance(data, list):
        return data
    return []
