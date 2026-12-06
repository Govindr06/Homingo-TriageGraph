"""Outbound webhook HTTP dispatcher."""

import requests


def dispatch_outbound_webhook(target_url: str, payload: dict) -> dict:
    """POST webhook payload to validated merchant endpoint."""
    resp = requests.post(target_url, json=payload, timeout=5, verify=True)
    return {"status_code": resp.status_code}
