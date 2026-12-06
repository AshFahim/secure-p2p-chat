"""Thin wrappers around the `cryptography` library.

- Identity keys: RSA-2048, stored as PEM in a local directory.
- Fingerprint:   SHA-256 of the DER-encoded public key (SubjectPublicKeyInfo).
- Key transport: RSA-OAEP (SHA-256) for confidentiality, RSA-PSS (SHA-256) for signatures.
- Messages:      AES-256-GCM (authenticated encryption).
"""

import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag  # noqa: F401 (re-exported)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PRIVATE_KEY_FILE = "identity_private.pem"
PUBLIC_KEY_FILE = "identity_public.pem"


# ---------- identity keys ----------

def load_or_create_identity(keys_dir: str | Path) -> tuple[rsa.RSAPrivateKey, bool]:
    """Load the RSA-2048 identity key from keys_dir, generating it on first launch.

    Returns (private_key, created).
    """
    keys_dir = Path(keys_dir)
    priv_path = keys_dir / PRIVATE_KEY_FILE
    if priv_path.exists():
        key = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
        return key, False

    keys_dir.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    os.chmod(priv_path, 0o600)
    (keys_dir / PUBLIC_KEY_FILE).write_bytes(public_pem(key.public_key()))
    return key, True


def public_pem(pub: rsa.RSAPublicKey) -> bytes:
    return pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def load_public_pem(data: bytes) -> rsa.RSAPublicKey:
    pub = serialization.load_pem_public_key(data)
    if not isinstance(pub, rsa.RSAPublicKey):
        raise ValueError("not an RSA public key")
    return pub


def fingerprint(pub: rsa.RSAPublicKey) -> bytes:
    """SHA-256 over the DER SubjectPublicKeyInfo (32 raw bytes)."""
    der = pub.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return digest.finalize()


def format_fp(fp: bytes) -> str:
    """Human-readable fingerprint: 'A1B2 C3D4 ...' (16 groups of 4 hex chars)."""
    h = fp.hex().upper()
    return " ".join(h[i : i + 4] for i in range(0, len(h), 4))


# ---------- RSA-OAEP / RSA-PSS ----------

_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def rsa_encrypt(pub: rsa.RSAPublicKey, data: bytes) -> bytes:
    return pub.encrypt(data, _OAEP)


def rsa_decrypt(priv: rsa.RSAPrivateKey, data: bytes) -> bytes:
    return priv.decrypt(data, _OAEP)


def sign(priv: rsa.RSAPrivateKey, data: bytes) -> bytes:
    return priv.sign(data, _PSS, hashes.SHA256())


def verify(pub: rsa.RSAPublicKey, sig: bytes, data: bytes) -> bool:
    try:
        pub.verify(sig, data, _PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False


# ---------- AES-256-GCM ----------

def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Returns (nonce, ciphertext||tag). Uses a fresh random 96-bit nonce."""
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Raises InvalidTag if the ciphertext, nonce or AAD was modified."""
    return AESGCM(key).decrypt(nonce, ciphertext, aad)
