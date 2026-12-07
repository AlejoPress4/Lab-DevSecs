"""1.b Firma Digital (RSA-PSS) y 1.d Cifrado Asimétrico de Llave Pública (RSA-OAEP).

Reemplaza RSA-1024 con PKCS#1 v1.5 (vulnerable a factorización y ataques de
oráculo de relleno Bleichenbacher) por RSA-2048 con:
  - Firma Digital: RSA-PSS + SHA-256 (RFC 8017)
  - Cifrado Asimétrico: RSA-OAEP + MGF1(SHA-256) + SHA-256 (RFC 8017)
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def _to_bytes(data: str | bytes) -> bytes:
    return data.encode("utf-8") if isinstance(data, str) else data


def generate_rsa_keypair(key_size: int = 2048) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Genera un par de claves RSA seguro (mínimo 2048 bits por NIST SP 800-131A)."""
    if key_size < 2048:
        raise ValueError("El tamaño mínimo seguro de clave RSA es 2048 bits.")

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )
    return private_key, private_key.public_key()


def export_rsa_public_pem(public_key: rsa.RSAPublicKey) -> str:
    """Serializa la llave pública RSA en formato PEM estándar (SubjectPublicKeyInfo)."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def sign_rsa_pss(message: str | bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    """Firma un mensaje usando la llave privada con RSA-PSS y SHA-256."""
    return private_key.sign(
        _to_bytes(message),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def verify_rsa_pss(
    message: str | bytes,
    signature: bytes,
    public_key: rsa.RSAPublicKey,
) -> bool:
    """Verifica una firma RSA-PSS usando la llave pública correspondiente."""
    try:
        public_key.verify(
            signature,
            _to_bytes(message),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


def encrypt_rsa_oaep(plaintext: str | bytes, public_key: rsa.RSAPublicKey) -> bytes:
    """Cifra un mensaje usando la llave pública con RSA-OAEP (SHA-256)."""
    return public_key.encrypt(
        _to_bytes(plaintext),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def decrypt_rsa_oaep(ciphertext: bytes, private_key: rsa.RSAPrivateKey) -> str:
    """Descifra un texto cifrado RSA-OAEP usando la llave privada."""
    plaintext_bytes = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return plaintext_bytes.decode("utf-8")
