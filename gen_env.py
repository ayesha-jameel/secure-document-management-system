"""Print fresh random secrets for docker compose:  python scripts/gen_env.py > .env"""
import secrets
print(f"SDMS_JWT_SECRET={secrets.token_urlsafe(48)}")
print(f"SDMS_AUDIT_HMAC_KEY={secrets.token_urlsafe(48)}")
