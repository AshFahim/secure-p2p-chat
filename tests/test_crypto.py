import os

import pytest

from securechat import crypto


def test_identity_created_once_and_reloaded(tmp_path):
    k1, created1 = crypto.load_or_create_identity(tmp_path)
    k2, created2 = crypto.load_or_create_identity(tmp_path)
    assert created1 and not created2
    assert k1.key_size == 2048
    assert crypto.fingerprint(k1.public_key()) == crypto.fingerprint(k2.public_key())
    assert (tmp_path / crypto.PUBLIC_KEY_FILE).exists()


def test_fingerprint_format(tmp_path):
    key, _ = crypto.load_or_create_identity(tmp_path)
    fp = crypto.fingerprint(key.public_key())
    assert len(fp) == 32
    text = crypto.format_fp(fp)
    assert len(text.split()) == 16 and text.replace(" ", "") == fp.hex().upper()


def test_pem_roundtrip(tmp_path):
    key, _ = crypto.load_or_create_identity(tmp_path)
    pub = crypto.load_public_pem(crypto.public_pem(key.public_key()))
    assert crypto.fingerprint(pub) == crypto.fingerprint(key.public_key())


def test_oaep_and_pss(tmp_path):
    key, _ = crypto.load_or_create_identity(tmp_path)
    secret = os.urandom(32)
    assert crypto.rsa_decrypt(key, crypto.rsa_encrypt(key.public_key(), secret)) == secret
    sig = crypto.sign(key, b"hello")
    assert crypto.verify(key.public_key(), sig, b"hello")
    assert not crypto.verify(key.public_key(), sig, b"hellO")


def test_aes_gcm_detects_tampering():
    k = os.urandom(32)
    nonce, ct = crypto.aes_encrypt(k, b"secret", b"aad")
    assert crypto.aes_decrypt(k, nonce, ct, b"aad") == b"secret"
    bad = bytes([ct[0] ^ 1]) + ct[1:]
    with pytest.raises(crypto.InvalidTag):
        crypto.aes_decrypt(k, nonce, bad, b"aad")
    with pytest.raises(crypto.InvalidTag):
        crypto.aes_decrypt(k, nonce, ct, b"other aad")
