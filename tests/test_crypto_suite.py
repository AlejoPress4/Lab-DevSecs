"""Pruebas unitarias y de seguridad para la Suite Criptográfica (Parte 1)."""

import os

import pytest
from cryptography.exceptions import InvalidTag

from crypto_suite import (
    EncryptedPayload,
    compute_digest,
    compute_hmac_sha256,
    decrypt_aes_gcm,
    decrypt_rsa_oaep,
    encrypt_aes_gcm,
    encrypt_rsa_oaep,
    generate_aes_key,
    generate_ecc_keypair,
    generate_rsa_keypair,
    sign_ecdsa,
    sign_rsa_pss,
    verify_digest,
    verify_ecdsa,
    verify_hmac_sha256,
    verify_rsa_pss,
)


def test_message_digest_integrity_and_avalanche() -> None:
    msg = "Laboratorio Programación Segura"
    h1 = compute_digest(msg, "sha256")
    h2 = compute_digest(msg + "!", "sha256")
    h3 = compute_digest(msg, "sha3_256")

    assert len(h1) == 64
    assert len(h3) == 64
    assert h1 != h2
    assert h1 != h3
    assert verify_digest(msg, h1, "sha256") is True
    assert verify_digest(msg + "!", h1, "sha256") is False


def test_hmac_sha256_verification() -> None:
    key = os.urandom(32)
    other_key = os.urandom(32)
    mac = compute_hmac_sha256("mensaje autenticado", key)

    assert verify_hmac_sha256("mensaje autenticado", key, mac) is True
    assert verify_hmac_sha256("mensaje alterado", key, mac) is False
    assert verify_hmac_sha256("mensaje autenticado", other_key, mac) is False


def test_rsa_pss_digital_signature() -> None:
    priv, pub = generate_rsa_keypair(2048)
    _, other_pub = generate_rsa_keypair(2048)
    message = "Documento oficial firmado con RSA-PSS"

    signature = sign_rsa_pss(message, priv)
    assert verify_rsa_pss(message, signature, pub) is True
    assert verify_rsa_pss(message + " alterado", signature, pub) is False
    assert verify_rsa_pss(message, signature, other_pub) is False


def test_rsa_rejects_weak_key_size() -> None:
    with pytest.raises(ValueError):
        generate_rsa_keypair(1024)


def test_aes_256_gcm_roundtrip_and_tamper_detection() -> None:
    key = generate_aes_key()
    aad = b"tenant=lab"
    plaintext = "Secreto corporativo confidencial"

    payload = encrypt_aes_gcm(plaintext, key, associated_data=aad)
    assert decrypt_aes_gcm(payload, key, associated_data=aad) == plaintext

    # Alterar 1 bit del ciphertext debe fallar con InvalidTag
    corrupted = bytearray(payload.ciphertext_with_tag)
    corrupted[0] ^= 0x01
    tampered = EncryptedPayload(nonce=payload.nonce, ciphertext_with_tag=bytes(corrupted))
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(tampered, key, associated_data=aad)

    # AAD distinto también debe fallar
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(payload, key, associated_data=b"tenant=otro")


def test_rsa_oaep_encryption_roundtrip() -> None:
    priv, pub = generate_rsa_keypair(2048)
    plaintext = "Clave de sesión cifrada con llave pública RSA-OAEP"

    ct1 = encrypt_rsa_oaep(plaintext, pub)
    ct2 = encrypt_rsa_oaep(plaintext, pub)
    # OAEP es probabilístico: el mismo texto plano genera ciphertexts distintos
    assert ct1 != ct2
    assert decrypt_rsa_oaep(ct1, priv) == plaintext
    assert decrypt_rsa_oaep(ct2, priv) == plaintext


def test_ecc_ecdsa_signature_and_verification() -> None:
    priv, pub = generate_ecc_keypair()
    _, other_pub = generate_ecc_keypair()
    message = "Transacción firmada con ECDSA NIST P-256"

    signature = sign_ecdsa(message, priv)
    assert verify_ecdsa(message, signature, pub) is True
    assert verify_ecdsa(message + "x", signature, pub) is False
    assert verify_ecdsa(message, signature, other_pub) is False
