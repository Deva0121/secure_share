from __future__ import annotations

import base64
import io

import pytest

from ssd.crypto import (KEY_CLASSES, CryptoError, SealedValue, aes_gcm_decrypt, aes_gcm_encrypt, constant_time_equal, generate_access_key,
                        hash_pin, new_key, new_token, verify_pin)
from ssd.keystore import KeyStore, KeyStoreError, MemoryKeyring
from ssd.portal.crypto_store import CHUNK, LocalDevKek, Vault

PEPPER = b"q" * 32


def test_tokens_are_256_bit_and_unique():
    toks = {new_token() for _ in range(200)}
    assert len(toks) == 200
    t = next(iter(toks))
    assert len(base64.urlsafe_b64decode(t + "=")) == 32
    with pytest.raises(ValueError):
        new_token(16)


def test_pin_hash_and_verify():
    pin = generate_access_key()
    h = hash_pin(pin, PEPPER)
    assert h.startswith("$argon2id$v=19$m=65536,t=3,p=4")
    assert verify_pin(h, pin, PEPPER)
    assert not verify_pin(h, pin[:-1], PEPPER)
    assert not verify_pin(h, pin, b"x" * 32), "different pepper must not verify"
    assert not verify_pin("garbage", pin, PEPPER)


def test_pin_requires_pepper():
    with pytest.raises(CryptoError):
        hash_pin("1234", b"")


def test_gcm_roundtrip_tamper_and_aad():
    k = new_key()
    blob = aes_gcm_encrypt(k, b"hello", b"id-1")
    assert aes_gcm_decrypt(k, blob, b"id-1") == b"hello"
    with pytest.raises(CryptoError):
        aes_gcm_decrypt(k, blob, b"id-2")
    tampered = bytearray(blob)
    tampered[-1] ^= 1
    with pytest.raises(CryptoError):
        aes_gcm_decrypt(k, bytes(tampered), b"id-1")
    # nonces are random: same plaintext encrypts differently
    assert aes_gcm_encrypt(k, b"hello", b"id-1") != blob


def test_constant_time_equal():
    assert constant_time_equal("abc", "abc") and not constant_time_equal("abc", "abd")


def test_sealed_value_wipe_and_consume():
    s = SealedValue(b"top")
    assert s.reveal() == b"top"
    assert s.reveal(consume=True) == b"top"
    assert s.wiped
    with pytest.raises(CryptoError):
        s.reveal()
    s2 = SealedValue(b"x")
    s2.wipe()
    with pytest.raises(CryptoError):
        s2.reveal()
    assert "x" not in repr(s2)


def test_sealed_value_expiry():
    s = SealedValue(b"x", ttl_seconds=0.001)
    import time
    time.sleep(0.01)
    with pytest.raises(CryptoError):
        s.reveal()


def test_keystore_create_and_env_override(monkeypatch):
    ks = KeyStore("test", MemoryKeyring())
    monkeypatch.delenv("SSD_AUDIT_HMAC_KEY", raising=False)
    a = ks.get_or_create("audit-hmac-key")
    assert len(a) == 32 and ks.get_or_create("audit-hmac-key") == a
    monkeypatch.setenv("SSD_AUDIT_HMAC_KEY", base64.b64encode(b"z" * 32).decode())
    assert ks.get_or_create("audit-hmac-key") == b"z" * 32
    monkeypatch.setenv("SSD_AUDIT_HMAC_KEY", base64.b64encode(b"short").decode())
    with pytest.raises(KeyStoreError):
        ks.get_or_create("audit-hmac-key")


@pytest.fixture
def vault(tmp_path):
    return Vault(LocalDevKek(tmp_path))


def test_vault_value_binds_object_id(vault):
    wrapped, ct = vault.encrypt_value("sid-1", b"pw")
    assert b"pw" not in ct
    assert vault.decrypt_value("sid-1", wrapped, ct) == b"pw"
    with pytest.raises(CryptoError):
        vault.decrypt_value("sid-2", wrapped, ct)  # DEK wrap AAD binds the id


def test_chunked_file_roundtrip_and_tamper(vault, tmp_path):
    data = b"A" * (CHUNK * 2 + 123)
    dst = tmp_path / "f.bin"
    with open(dst, "wb") as out:
        wrapped, total, digest = vault.encrypt_file("fid", io.BytesIO(data), out)
    assert total == len(data)
    assert b"".join(vault.decrypting_reader("fid", wrapped, dst)) == data
    raw = bytearray(dst.read_bytes())
    raw[50] ^= 1
    dst.write_bytes(bytes(raw))
    with pytest.raises(CryptoError):
        vault.verify_file("fid", wrapped, dst)


def test_chunked_file_truncation_detected(vault, tmp_path):
    data = b"B" * (CHUNK + 10)
    dst = tmp_path / "f.bin"
    with open(dst, "wb") as out:
        wrapped, _, _ = vault.encrypt_file("fid", io.BytesIO(data), out)
    raw = dst.read_bytes()
    # drop the final chunk entirely
    first_len = int.from_bytes(raw[9:13], "big")
    dst.write_bytes(raw[:13 + first_len])
    with pytest.raises(CryptoError):
        vault.verify_file("fid", wrapped, dst)


def test_access_keys_are_long_mixed_and_safe_to_copy():
    keys = [generate_access_key() for _ in range(2000)]
    assert len(set(keys)) == len(keys)
    for k in keys:
        assert len(k) == 40 and k[0].isalnum() and k[-1].isalnum()
        assert all(sum(c in cls for c in k) >= 2 for cls in KEY_CLASSES)
        assert not set(k) & set("IlOo01*_~`-.@:'\"<>\\ ")
