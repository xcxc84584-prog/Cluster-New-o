"""Credential primitives. Never pass raw credentials into audit messages."""
import hashlib, hmac, secrets

def token():
    return secrets.token_urlsafe(32)

def token_hash(value):
    return hashlib.sha256(value.encode()).hexdigest()

def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14,r=8,p=1).hex()

def verify(password, salt, expected):
    return hmac.compare_digest(password_hash(password,salt),expected)
