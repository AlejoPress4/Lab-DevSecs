"""Suite criptográfica moderna alineada con NIST SP 800-131A Rev. 2 y OWASP A02."""

from .asymmetric import (
    decrypt_rsa_oaep,
    encrypt_rsa_oaep,
    export_rsa_public_pem,
    generate_rsa_keypair,
    sign_rsa_pss,
    verify_rsa_pss,
)
from .digest import compute_digest, compute_hmac_sha256, verify_digest, verify_hmac_sha256
from .ecc import (
    export_ecc_public_pem,
    generate_ecc_keypair,
    sign_ecdsa,
    verify_ecdsa,
)
from .symmetric import (
    EncryptedPayload,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    generate_aes_key,
)

__all__ = [
    "EncryptedPayload",
    "compute_digest",
    "compute_hmac_sha256",
    "decrypt_aes_gcm",
    "decrypt_rsa_oaep",
    "encrypt_aes_gcm",
    "encrypt_rsa_oaep",
    "export_ecc_public_pem",
    "export_rsa_public_pem",
    "generate_aes_key",
    "generate_ecc_keypair",
    "generate_rsa_keypair",
    "sign_ecdsa",
    "sign_rsa_pss",
    "verify_digest",
    "verify_ecdsa",
    "verify_hmac_sha256",
    "verify_rsa_pss",
]
