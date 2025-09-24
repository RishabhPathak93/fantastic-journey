import os
import json
import requests
from django.conf import settings
from datetime import datetime, timezone
from functools import wraps
from django.http import JsonResponse

CONFIG_PATH = "./license_data/license_config.json"
TOKEN_PATH = "./license_data/assertion_jwt.json"
CENTRAL_URL = getattr(settings, "CENTRAL_URL", "http://localhost:8000")

def load_config():
    with open(CONFIG_PATH, "r") as f:
        return json.load(f)

def load_assertion_jwt():
    if not os.path.exists(TOKEN_PATH):
        return None
    with open(TOKEN_PATH, "r") as f:
        data = json.load(f)
        # check expiry
        if data.get("exp") and datetime.now(timezone.utc).timestamp() < data["exp"]:
            return data["token"]
    return None

def save_assertion_jwt(token, exp):
    os.makedirs(os.path.dirname(TOKEN_PATH), exist_ok=True)
    with open(TOKEN_PATH, "w") as f:
        json.dump({"token": token, "exp": exp}, f)

def refresh_assertion(usage_type=None):
    """Perform challenge + assertion with Central to get new token."""
    config = load_config()
    license_id = config["license_id"]
    local_id = config.get("local_id")  # saved during provisioning
    provisioning_jwt = config.get("provisioning_jwt")

    # Step 1: request challenge
    r = requests.post(f"{CENTRAL_URL}/api/local/challenge/", json={
        "license_id": license_id,
        "local_id": local_id,
        "provisioning_jwt": provisioning_jwt
    })
    r.raise_for_status()
    nonce = r.json()["nonce"]

    # Step 2: sign nonce with local private key
    from licenses.services.crypto import load_private_key, sign_nonce
    private_key = load_private_key("./license_data/local_private.pem")
    signed_nonce = sign_nonce(private_key, nonce)

    # Step 3: send assertion (with usage_type if provided)
    body = {
        "license_id": license_id,
        "local_id": local_id,
        "provisioning_jwt": provisioning_jwt,
        "nonce": nonce,
        "signed_nonce": signed_nonce,
    }
    if usage_type:
        body["usage_type"] = usage_type

    r2 = requests.post(f"{CENTRAL_URL}/api/local/assertion/", json=body)
    r2.raise_for_status()
    data = r2.json()

    token = data["assertion_jwt"]
    exp = data.get("exp", int(datetime.now(timezone.utc).timestamp()) + 600)
    save_assertion_jwt(token, exp)
    return token

def ensure_assertion_jwt(usage_type=None):
    token = load_assertion_jwt()
    if token:
        return token
    return refresh_assertion(usage_type)

def require_assertion_jwt(usage_type=None):
    """
    Decorator for protecting local APIs that need valid license & usage enforcement.
    Example:
        @require_assertion_jwt("scan")
        def start_scan(request): ...
    """
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(request, *args, **kwargs):
            try:
                token = ensure_assertion_jwt(usage_type)
                request.assertion_jwt = token
                print("Its working")
                return view_func(request, *args, **kwargs)
            except Exception as e:
                return JsonResponse({"error": str(e)}, status=401)
        return wrapper
    return decorator
