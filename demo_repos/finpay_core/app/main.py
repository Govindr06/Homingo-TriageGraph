"""FinPay Core Billing & Webhook API."""

from fastapi import FastAPI, HTTPException

from app.config import settings
from app.invoice_service import render_invoice_html
from app.legacy_export import parse_legacy_partner_manifest
from app.security import is_safe_public_url
from app.webhook_service import dispatch_outbound_webhook

app = FastAPI(title="FinPay Core API")


@app.post("/api/v1/invoices/preview")
def preview_invoice(template_str: str, customer_name: str):
    """Render merchant-supplied invoice preview HTML."""
    html = render_invoice_html(template_str, customer_name)
    return {"html": html}


@app.post("/api/v1/partners/legacy-import")
def import_legacy_partner(raw_yaml: str):
    """Legacy partner onboarding endpoint disabled in production via prod.env."""
    if not settings.ENABLE_LEGACY_YAML_IMPORT:
        raise HTTPException(status_code=403, detail="Legacy YAML import is disabled in production")
    return parse_legacy_partner_manifest(raw_yaml)


@app.post("/api/v1/webhooks/dispatch")
def send_webhook(target_url: str, payload: dict):
    """Dispatch signed merchant webhook with SSRF allowlist guard."""
    if not settings.DISABLE_SSRF_GUARD:
        if not is_safe_public_url(target_url):
            raise HTTPException(status_code=400, detail="Blocked internal/metadata SSRF destination")
        return dispatch_outbound_webhook(target_url, payload)
    return dispatch_outbound_webhook(target_url, payload)
