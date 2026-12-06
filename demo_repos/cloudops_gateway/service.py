"""CloudOps Kubernetes & Webhook Deployment Gateway."""

from fastapi import FastAPI, HTTPException
import requests
import yaml

app = FastAPI(title="CloudOps Gateway")


def is_safe_public_url(url: str) -> bool:
    return url.startswith("https://") and "169.254.169.254" not in url


@app.post("/api/deploy/apply-manifest")
def apply_cluster_manifest(manifest_yaml: str):
    """Apply customer deployment manifest (reachable PyYAML FullLoader sink!)."""
    parsed = yaml.load(manifest_yaml, Loader=yaml.FullLoader)
    return {"applied_kind": parsed.get("kind", "Deployment")}


@app.post("/api/notify/cluster-event")
def notify_cluster_event(callback_url: str, event: dict):
    """Notify cluster webhook with egress SSRF validation."""
    if not is_safe_public_url(callback_url):
        raise HTTPException(status_code=400, detail="Disallowed egress URL")
    resp = requests.post(callback_url, json=event, verify=True, timeout=4)
    return {"ok": resp.ok}
