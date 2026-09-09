import os
from pathlib import Path

import urllib3


FLASK_PORT = int(os.environ.get("PORT", 8080))
PODS_CONFIG = os.environ.get("PODS_CONFIG", "pods.yaml")
POD_REGISTRY_DIR = Path(os.environ.get("POD_REGISTRY_DIR", ".pod_registry")).resolve()
MAX_WORKERS = 8
BACKUP_DIR = Path(os.environ.get("APSTRA_BACKUP_DIR", "apstra_backups")).resolve()
SCHEDULE_FILE = Path(os.environ.get("APSTRA_BACKUP_SCHEDULE_FILE", "apstra_backup_schedules.json")).resolve()
AUDIT_LOG_FILE = Path(os.environ.get("AUDIT_LOG_FILE", "audit.log")).resolve()
APP_TOKEN = os.environ.get("APP_TOKEN", "")


def env_truthy(name, default=False):
    value = os.environ.get(name)
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


APSTRA_VERIFY = env_truthy("APSTRA_VERIFY", default=False)
if not APSTRA_VERIFY:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
