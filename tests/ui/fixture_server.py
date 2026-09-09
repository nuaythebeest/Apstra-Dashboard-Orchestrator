"""Isolated UI test server: fictional devices; never connects to Apstra."""
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests/unit"))

from flask import Flask, jsonify, render_template, request
from services.system_settings import register
from services.microsegmentation import register as register_microsegmentation
from test_system_settings import FakeApstra

app = Flask(__name__, template_folder=str(ROOT / "templates"), static_folder=str(ROOT / "static"))
session = FakeApstra()
for node in session.nodes.values():
    node.update(model="QFX5120-48Y", version="24.4R1")
store_dir = tempfile.TemporaryDirectory(prefix="alm-ui-test-")
register(app, lambda pod: session, store_dir.name)
register_microsegmentation(app, lambda pod: session, store_dir.name)
pods = [{"id":"demo", "name":"DC Lab · Demo", "host":"https://example.invalid", "source":"bootstrap", "connected":True,
         "overall_status":"ok", "total_blueprints":2, "total_devices":2, "total_anomalies":0, "total_critical":0,
         "blueprints":[{"id":"fabric", "label":"Campus Fabric", "device_count":2, "anomaly_count":0, "status":"ok"},
                       {"id":"second", "label":"Second Fabric", "device_count":2, "anomaly_count":0, "status":"ok"}]}]

@app.get("/")
def index(): return render_template("index.html", pods=pods)

@app.post("/api/pods")
def add_runtime_pod():
    body = request.get_json(force=True)
    pod = {
        "id": "runtime-lab",
        "name": body.get("name") or "Runtime Lab",
        "host": str(body["host"]).rstrip("/"),
        "source": "runtime",
        "connected": True,
        "overall_status": "ok",
        "total_blueprints": 0,
        "total_devices": 0,
        "total_anomalies": 0,
        "total_critical": 0,
        "blueprints": [],
    }
    pods[:] = [existing for existing in pods if existing["id"] != pod["id"]]
    pods.append(pod)
    return jsonify(pod={key: pod[key] for key in ("id", "name", "host")}, state="connected"), 201

@app.delete("/api/pods/<pod_id>")
def delete_runtime_pod(pod_id):
    before = len(pods)
    pods[:] = [pod for pod in pods if not (pod["id"] == pod_id and pod.get("source") == "runtime")]
    if len(pods) == before:
        return jsonify(error="Only clusters added from this UI can be removed"), 404
    return jsonify(deleted={"id": pod_id})

@app.route("/api/<path:path>", methods=["GET","POST","PUT","PATCH","DELETE"])
def api(path):
    if path == "pods": return jsonify(pods=pods)
    if path == "db-backups": return jsonify(backups=[], jobs=[], schedules=[], backup_dir="Fixture storage")
    if path.endswith("/review"):
        return jsonify(status={"staging_version":session.version,"deployed_version":10},validation={"version":session.version,"errors_count":0,"warnings_count":0},diff={"digest":{"node":{"added":len(session.configlets)},"relationship":{}}})
    if path.endswith("/commit-check"):
        return jsonify(state="pending", version=session.version) if request.method=="POST" else jsonify(blueprint={"state":"success","validity":"fresh","blueprint_version":session.version},systems={"SER1":{"state":"success"},"SER2":{"state":"success"}})
    if path.endswith("/diff-status"): return jsonify(staging_version=session.version,deployed_version=10)
    if path.endswith("/diff"): return jsonify(digest={"node":{"added":len(session.configlets)},"relationship":{}})
    if path.endswith("/switches"):
        label = "Other Leaf" if "/second/" in path else "Leaf"
        return jsonify(switches=[dict(id=k,label=label+str(i+1),role="leaf",deploy_mode="deploy",op_status="connected",platform="vEX",hostname=k,system_id=n["system_id"],mgmt_ip=f"10.0.0.{i+11}") for i,(k,n) in enumerate(session.nodes.items())])
    if path.endswith("/interfaces"): return jsonify(interfaces=[],up_count=0,down_count=0)
    if path.endswith("/routing-zones"): return jsonify(routing_zones=[])
    if path.endswith("/virtual-networks"): return jsonify(virtual_networks=[])
    if path.endswith("/connectivity-templates"): return jsonify(connectivity_templates=[])
    if path.endswith("/anomalies"): return jsonify(anomalies=[],total=0,by_type={},by_severity={})
    if path.endswith("/configlets"): return jsonify(configlets=[],presets=[])
    if path.endswith("/configlet-presets"): return jsonify(presets=[])
    if path.endswith("/logical-devices"): return jsonify(logical_devices=[])
    return jsonify(error="Unimplemented fixture endpoint: " + path), 404

if __name__ == "__main__": app.run(host="127.0.0.1",port=8099,debug=False)
