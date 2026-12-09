"""Freemius request construction only. No network transport, SDK or merchant secrets."""
import re


def activation_request(product_id, device_id, license_key):
    """Official App activation endpoint; title is deliberately not the OS hostname."""
    if not re.fullmatch(r"[1-9][0-9]*", str(product_id)) or not re.fullmatch(r"[a-f0-9]{32}", device_id):
        raise ValueError("INVALID_PRODUCT_OR_DEVICE")
    if not isinstance(license_key, str) or not 1 <= len(license_key) <= 256:
        raise ValueError("INVALID_LICENSE_KEY")
    return {"method": "POST", "url": f"https://api.freemius.com/v1/products/{product_id}/licenses/activate.json",
            "json": {"uid": device_id, "license_key": license_key, "title": "BatchSeal installation"}}


def classify_activation_response(response):
    """A provider response is not a vendor-signed offline entitlement."""
    if not isinstance(response, dict):
        return "REJECTED"
    if "error" in response:
        return "REJECTED"
    if isinstance(response.get("install"), dict) and isinstance(response.get("license"), dict):
        return "FULFILMENT_REVIEW_REQUIRED"
    return "REJECTED"


LIVE_CHECKOUT_ENABLED = False
