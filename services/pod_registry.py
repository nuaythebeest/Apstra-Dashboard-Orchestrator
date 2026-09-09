"""Encrypted, runtime-added Apstra cluster registry.

`pods.yaml` remains an optional read-only bootstrap source. Clusters added from
the UI are stored separately so their credentials never land in YAML or API
responses.
"""
import json
import os
import sqlite3
import threading
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import Fernet


class PodRegistryError(ValueError):
    pass


class PodRegistry:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.lock = threading.RLock()

    def _connection(self):
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        key_path = self.directory / "pods.key"
        try:
            fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as handle:
                handle.write(Fernet.generate_key())
        cipher = Fernet(key_path.read_bytes())
        database = self.directory / "pods.sqlite3"
        connection = sqlite3.connect(str(database))
        os.chmod(database, 0o600)
        connection.execute("CREATE TABLE IF NOT EXISTS clusters (id TEXT PRIMARY KEY, document BLOB NOT NULL)")
        return connection, cipher

    def prepare(self, body):
        if not isinstance(body, dict):
            raise PodRegistryError("Cluster details must be a JSON object")
        raw_host = str(body.get("host") or "").strip()
        if raw_host and "://" not in raw_host:
            raw_host = "https://" + raw_host
        parsed = urlsplit(raw_host)
        allowed_paths = {"", "/", "/api", "/api/"}
        if (parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username or
                parsed.password or parsed.query or parsed.fragment or parsed.path not in allowed_paths):
            raise PodRegistryError("Enter an Apstra HTTP(S) URL, optionally ending in /api")
        host = parsed.scheme + "://" + parsed.netloc
        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")
        if not username or len(username) > 255 or any(char in username for char in "\r\n"):
            raise PodRegistryError("Username is required")
        if not password or len(password) > 1024 or any(char in password for char in "\r\n"):
            raise PodRegistryError("Password is required")
        name = str(body.get("name") or parsed.hostname).strip()
        if not name or len(name) > 80 or any(char in name for char in "\r\n"):
            raise PodRegistryError("Cluster name is invalid")
        return {"id": "cluster-" + uuid.uuid4().hex[:12], "name": name, "host": host,
                "username": username, "password": password, "source": "runtime"}

    def pods(self):
        with self.lock:
            connection, cipher = self._connection()
            try:
                rows = connection.execute("SELECT document FROM clusters ORDER BY id").fetchall()
            finally:
                connection.close()
        return [json.loads(cipher.decrypt(row[0])) for row in rows]

    def add(self, body):
        return self.persist(self.prepare(body))

    def get(self, cluster_id):
        return next((pod for pod in self.pods() if pod["id"] == cluster_id), None)

    def persist(self, pod):
        with self.lock:
            connection, cipher = self._connection()
            try:
                with connection:
                    connection.execute("INSERT INTO clusters (id, document) VALUES (?, ?)",
                                       (pod["id"], cipher.encrypt(json.dumps(pod, sort_keys=True).encode())))
            finally:
                connection.close()
        return pod

    def remove(self, cluster_id):
        """Remove one UI-managed cluster and its encrypted credential record."""
        with self.lock:
            connection, _ = self._connection()
            try:
                with connection:
                    cursor = connection.execute("DELETE FROM clusters WHERE id = ?", (cluster_id,))
                    return cursor.rowcount == 1
            finally:
                connection.close()

    @staticmethod
    def public(pod):
        return {key: pod[key] for key in ("id", "name", "host", "source")}
