"""All cryptography goes through this module and ONLY uses the audited
`cryptography` library (OpenSSL backend). No algorithm is implemented here.

Key hierarchy
-------------
  password --Argon2id(salt_pk)--> KEK_pw (256-bit)
  KEK_pw   --AES-256-GCM-------> user's RSA-3072 private key (PKCS#8), stored encrypted
  user public key --RSA-OAEP-SHA256--> wraps each document DEK (one wrap per authorised user)
  DEK (256-bit, random, per document & per version) --AES-256-GCM--> document blob + metadata
  session key (random, cookie) --AES-256-GCM--> copy of private key held for the session
"""
import hashlib
import hmac
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

NONCE_LEN = 12          # 96-bit GCM nonce (NIST SP 800-38D recommendation)
KEY_LEN = 32            # 256-bit keys
RSA_BITS = 3072         # ~128-bit security (NIST SP 800-57)

# Argon2id parameters - above the OWASP minimum (m=19 MiB, t=2, p=1).
ARGON2_MEMORY_KIB = 64 * 1024
ARGON2_ITERATIONS = 3
ARGON2_LANES = 4

_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)


class IntegrityError(Exception):
    """Raised when authenticated decryption or a hash comparison fails."""


# ---------------------------------------------------------------- hashing
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def constant_time_eq(a, b) -> bool:
    if isinstance(a, str):
        a = a.encode()
    if isinstance(b, str):
        b = b.encode()
    return hmac.compare_digest(a, b)


def hmac_sha256_hex(key: bytes, msg: bytes) -> str:
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- passwords
def _argon2(salt: bytes) -> Argon2id:
    return Argon2id(salt=salt, length=KEY_LEN, iterations=ARGON2_ITERATIONS,
                    lanes=ARGON2_LANES, memory_cost=ARGON2_MEMORY_KIB)


def hash_password(password: str) -> str:
    """Argon2id verifier in PHC string format (salt + params embedded)."""
    return _argon2(os.urandom(16)).derive_phc_encoded(password.encode())


def verify_password(password: str, phc: str) -> bool:
    try:
        Argon2id.verify_phc_encoded(password.encode(), phc)
        return True
    except Exception:  # InvalidKey or malformed hash
        return False


# A valid hash for a random password; used to equalise timing for unknown usernames.
DUMMY_PHC = hash_password(os.urandom(16).hex())


def derive_kek(password: str, salt: bytes) -> bytes:
    """Independent Argon2id derivation (different salt) for the key-encryption key."""
    return _argon2(salt).derive(password.encode())


# ---------------------------------------------------------------- symmetric AEAD
def new_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(NONCE_LEN)  # fresh random nonce; keys are single-purpose so reuse risk ~0
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise IntegrityError("AES-GCM authentication tag verification failed") from exc


def doc_aad(doc_id: str, version: int, purpose: str) -> bytes:
    """Associated data binds ciphertext to its document, version and purpose so that
    swapping blobs between documents or rolling back versions is detected."""
    return f"sdms:v1:{purpose}:{doc_id}:{version}".encode()


def encrypt_blob(dek: bytes, plaintext: bytes, doc_id: str, version: int) -> bytes:
    nonce, ct = aead_encrypt(dek, plaintext, doc_aad(doc_id, version, "content"))
    return nonce + ct  # on-disk format: nonce(12) || ciphertext || tag(16)


def decrypt_blob(dek: bytes, blob: bytes, doc_id: str, version: int) -> bytes:
    if len(blob) < NONCE_LEN + 16:
        raise IntegrityError("blob truncated")
    return aead_decrypt(dek, blob[:NONCE_LEN], blob[NONCE_LEN:], doc_aad(doc_id, version, "content"))


def encrypt_metadata(dek: bytes, meta: dict, doc_id: str, version: int) -> tuple[bytes, bytes]:
    return aead_encrypt(dek, json.dumps(meta, sort_keys=True).encode(),
                        doc_aad(doc_id, version, "metadata"))


def decrypt_metadata(dek: bytes, nonce: bytes, ct: bytes, doc_id: str, version: int) -> dict:
    return json.loads(aead_decrypt(dek, nonce, ct, doc_aad(doc_id, version, "metadata")))


# ---------------------------------------------------------------- asymmetric (per-user)
def generate_user_keypair() -> tuple[bytes, str]:
    """Returns (private key PKCS#8 DER, public key PEM)."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
    der = priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    pem = priv.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return der, pem


def protect_private_key(priv_der: bytes, password: str, user_id: str) -> dict:
    salt = os.urandom(16)
    kek = derive_kek(password, salt)
    nonce, ct = aead_encrypt(kek, priv_der, f"sdms:v1:userkey:{user_id}".encode())
    return {"pk_kdf_salt": salt, "pk_nonce": nonce, "enc_private_key": ct}


def recover_private_key(password: str, user_row) -> bytes:
    kek = derive_kek(password, user_row["pk_kdf_salt"])
    return aead_decrypt(kek, user_row["pk_nonce"], user_row["enc_private_key"],
                        f"sdms:v1:userkey:{user_row['id']}".encode())


def session_wrap_private_key(priv_der: bytes, session_key: bytes, session_id: str):
    return aead_encrypt(session_key, priv_der, f"sdms:v1:session:{session_id}".encode())


def session_unwrap_private_key(session_key: bytes, nonce: bytes, ct: bytes, session_id: str):
    return aead_decrypt(session_key, nonce, ct, f"sdms:v1:session:{session_id}".encode())


def wrap_dek(public_key_pem: str, dek: bytes) -> bytes:
    pub = serialization.load_pem_public_key(public_key_pem.encode())
    return pub.encrypt(dek, _OAEP)


def unwrap_dek(priv_der: bytes, wrapped: bytes) -> bytes:
    priv = serialization.load_der_private_key(priv_der, password=None)
    try:
        return priv.decrypt(wrapped, _OAEP)
    except ValueError as exc:
        raise IntegrityError("DEK unwrap failed") from exc
