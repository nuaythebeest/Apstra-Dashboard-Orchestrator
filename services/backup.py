import copy
import json
import os
import posixpath
import re
import shlex
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import paramiko


_backup_jobs = {}
_backup_jobs_lock = threading.Lock()
_schedule_lock = threading.Lock()


def utc_now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def safe_slug(value):
    value = re.sub(r"^https?://", "", str(value or ""), flags=re.I).strip().strip("/")
    value = re.sub(r"[^A-Za-z0-9_.-]+", "_", value)
    return value.strip("_") or "apstra"


def backup_meta_path(backup_path):
    return Path(str(backup_path) + ".json")


def load_json_file(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return copy.deepcopy(default)


def write_json_file(path, data):
    tmp = Path(str(path) + ".tmp")
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
    tmp.replace(path)


def read_backup_schedules(schedule_file):
    with _schedule_lock:
        data = load_json_file(schedule_file, {"schedules": []})
        schedules = data.get("schedules") or []
        sanitized = []
        changed = False
        for sched in schedules:
            safe = dict(sched)
            if "password" in safe:
                safe.pop("password", None)
                changed = True
            sanitized.append(safe)
        if changed:
            write_json_file(schedule_file, {"schedules": sanitized})
        return sanitized


def write_backup_schedules(schedule_file, schedules):
    with _schedule_lock:
        sanitized = []
        for sched in schedules:
            safe = dict(sched)
            safe.pop("password", None)
            sanitized.append(safe)
        write_json_file(schedule_file, {"schedules": sanitized})


def ssh_client(host, username, password, port=22):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        hostname=host,
        port=int(port or 22),
        username=username,
        password=password,
        timeout=15,
        banner_timeout=30,
        auth_timeout=30,
        look_for_keys=False,
        allow_agent=False,
    )
    return client


def ssh_run(client, command, password=None, timeout=900, sudo=False):
    if sudo:
        command = "sudo -S -p '' " + command
    stdin, stdout, stderr = client.exec_command(command, timeout=timeout, get_pty=sudo)
    if sudo and password:
        stdin.write(password + "\n")
        stdin.flush()
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    code = stdout.channel.recv_exit_status()
    if code != 0:
        detail = (out + "\n" + err).strip()
        raise RuntimeError(f"SSH command failed ({code}): {command}\n{detail[-2000:]}")
    return out, err


def newest_snapshot_dir(client, password):
    cmd = "find /var/lib/aos/snapshot -maxdepth 1 -mindepth 1 -type d -printf '%T@ %p\\n' | sort -nr | head -1 | cut -d' ' -f2-"
    out, _ = ssh_run(client, f"bash -lc {shlex.quote(cmd)}", password=password, sudo=True)
    path = out.strip().splitlines()[-1].strip() if out.strip() else ""
    if not path or not path.startswith("/var/lib/aos/snapshot/"):
        raise RuntimeError(f"Could not discover Apstra snapshot directory; got: {out!r}")
    return path


def list_local_backups(backup_dir):
    backup_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    for path in sorted(backup_dir.glob("*.tar.gz"), key=lambda p: p.stat().st_mtime, reverse=True):
        meta = load_json_file(backup_meta_path(path), {})
        rows.append({
            "file": path.name,
            "path": str(path),
            "size": path.stat().st_size,
            "created_at": meta.get("created_at") or datetime.fromtimestamp(path.stat().st_mtime).isoformat(timespec="seconds"),
            "host": meta.get("host") or "",
            "snapshot": meta.get("snapshot") or "",
            "source": meta.get("source") or "manual",
        })
    return rows


def run_apstra_db_backup(backup_dir, host, username, password, port=22, source="manual"):
    """Run aos_backup remotely and download a timestamped snapshot tarball locally."""
    if not host or not username or not password:
        raise ValueError("host, username, and password are required")
    backup_dir.mkdir(parents=True, exist_ok=True)
    started = utc_now_iso()
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    remote_tar = f"/tmp/alm_apstra_backup_{ts}_{os.getpid()}.tar.gz"
    client = ssh_client(host, username, password, port)
    try:
        backup_out, backup_err = ssh_run(client, "aos_backup", password=password, sudo=True, timeout=1800)
        snapshot_path = newest_snapshot_dir(client, password)
        snapshot_name = posixpath.basename(snapshot_path.rstrip("/"))
        verify_cmd = f"test -f {shlex.quote(snapshot_path)}/aos.data.tar.gz && test -x {shlex.quote(snapshot_path)}/aos_restore"
        ssh_run(client, f"bash -lc {shlex.quote(verify_cmd)}", password=password, sudo=True)
        tar_cmd = f"tar -C {shlex.quote(snapshot_path)} -czf {shlex.quote(remote_tar)} . && chmod 0644 {shlex.quote(remote_tar)}"
        ssh_run(client, f"bash -lc {shlex.quote(tar_cmd)}", password=password, sudo=True, timeout=900)
        local_name = f"apstra_db_{safe_slug(host)}_{ts}_{safe_slug(snapshot_name)}.tar.gz"
        local_path = backup_dir / local_name
        sftp = client.open_sftp()
        try:
            sftp.get(remote_tar, str(local_path))
        finally:
            sftp.close()
        if not local_path.exists() or local_path.stat().st_size <= 0:
            raise RuntimeError(f"Backup download failed or empty: {local_path}")
        meta = {
            "created_at": utc_now_iso(),
            "started_at": started,
            "host": host,
            "port": int(port or 22),
            "username": username,
            "snapshot": snapshot_name,
            "snapshot_path": snapshot_path,
            "file": local_path.name,
            "size": local_path.stat().st_size,
            "source": source,
            "backup_output_tail": (backup_out + "\n" + backup_err).strip()[-3000:],
        }
        write_json_file(backup_meta_path(local_path), meta)
        return meta
    finally:
        try:
            ssh_run(client, f"rm -f {shlex.quote(remote_tar)}", password=password, sudo=True, timeout=30)
        except Exception:
            pass
        client.close()


def run_apstra_db_restore(backup_dir, host, username, password, backup_file, port=22):
    """Upload a local backup tarball and run its aos_restore script remotely."""
    if not host or not username or not password:
        raise ValueError("host, username, and password are required")
    backup_path = (backup_dir / backup_file).resolve()
    if backup_dir not in backup_path.parents or not backup_path.exists() or backup_path.suffixes[-2:] != [".tar", ".gz"]:
        raise ValueError("backup_file must be one of the local .tar.gz backups")
    restore_id = f"alm_restore_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{os.getpid()}"
    remote_tar = f"/tmp/{restore_id}.tar.gz"
    remote_dir = f"/tmp/{restore_id}"
    client = ssh_client(host, username, password, port)
    restore_output = ""
    try:
        sftp = client.open_sftp()
        try:
            sftp.put(str(backup_path), remote_tar)
        finally:
            sftp.close()
        prep = (
            f"rm -rf {shlex.quote(remote_dir)} && mkdir -p {shlex.quote(remote_dir)} && "
            f"tar -xzf {shlex.quote(remote_tar)} -C {shlex.quote(remote_dir)} && "
            f"test -f {shlex.quote(remote_dir)}/aos.data.tar.gz && "
            f"test -f {shlex.quote(remote_dir)}/aos_restore && chmod +x {shlex.quote(remote_dir)}/aos_restore"
        )
        ssh_run(client, f"bash -lc {shlex.quote(prep)}", password=password, sudo=True, timeout=900)
        out, err = ssh_run(client, f"bash {shlex.quote(remote_dir)}/aos_restore", password=password, sudo=True, timeout=2400)
        restore_output = (out + "\n" + err).strip()
        try:
            status_out, _ = ssh_run(client, "service aos status --no-pager || service aos status", password=password, sudo=True, timeout=120)
        except Exception as e:
            status_out = f"status check failed after restore: {e}"
        return {
            "restored_at": utc_now_iso(),
            "host": host,
            "backup_file": backup_path.name,
            "restore_output_tail": restore_output[-5000:],
            "service_status_tail": status_out[-3000:],
        }
    finally:
        try:
            ssh_run(client, f"rm -rf {shlex.quote(remote_dir)} {shlex.quote(remote_tar)}", password=password, sudo=True, timeout=30)
        except Exception:
            pass
        client.close()


def new_backup_job(kind, fn, *args, **kwargs):
    job_id = f"job-{int(time.time())}-{os.getpid()}-{len(_backup_jobs)+1}"
    job = {"id": job_id, "kind": kind, "status": "running", "started_at": utc_now_iso(), "result": None, "error": None}
    with _backup_jobs_lock:
        _backup_jobs[job_id] = job

    def worker():
        try:
            job["result"] = fn(*args, **kwargs)
            job["status"] = "completed"
        except Exception as e:
            job["error"] = str(e)
            job["status"] = "failed"
        finally:
            job["finished_at"] = utc_now_iso()

    threading.Thread(target=worker, daemon=True).start()
    return job


def recent_backup_jobs(limit=20):
    with _backup_jobs_lock:
        return sorted(_backup_jobs.values(), key=lambda j: j.get("started_at", ""), reverse=True)[:limit]


def backup_scheduler_loop(backup_dir, schedule_file):
    while True:
        try:
            now = time.time()
            schedules = read_backup_schedules(schedule_file)
            changed = False
            for sched in schedules:
                if not sched.get("enabled"):
                    continue
                interval = max(int(sched.get("interval_minutes") or 60), 1)
                next_run = float(sched.get("next_run_epoch") or 0)
                if next_run and now < next_run:
                    continue
                if sched.get("running"):
                    continue
                sched["running"] = True
                changed = True

                def run_one(schedule_id=sched["id"]):
                    current = read_backup_schedules(schedule_file)
                    item = next((s for s in current if s.get("id") == schedule_id), None)
                    if not item:
                        return
                    try:
                        result = run_apstra_db_backup(
                            backup_dir,
                            item.get("host"),
                            item.get("username"),
                            os.environ.get("BACKUP_SSH_PASSWORD", ""),
                            item.get("port") or 22,
                            source=f"schedule:{schedule_id}",
                        )
                        item["last_status"] = "completed"
                        item["last_result"] = {"file": result.get("file"), "snapshot": result.get("snapshot"), "created_at": result.get("created_at")}
                    except Exception as e:
                        item["last_status"] = "failed"
                        item["last_error"] = str(e)
                    item["last_run_at"] = utc_now_iso()
                    item["running"] = False
                    item["next_run_epoch"] = time.time() + max(int(item.get("interval_minutes") or 60), 1) * 60
                    item["next_run_at"] = datetime.fromtimestamp(item["next_run_epoch"], timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
                    current = [item if s.get("id") == schedule_id else s for s in current]
                    write_backup_schedules(schedule_file, current)

                threading.Thread(target=run_one, daemon=True).start()
            if changed:
                write_backup_schedules(schedule_file, schedules)
        except Exception:
            pass
        time.sleep(15)
