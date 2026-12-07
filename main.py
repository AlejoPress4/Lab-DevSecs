"""Punto de entrada del Laboratorio de Programación Segura (Ciberseguridad & DevSecOps).

Modos de ejecución:
  python main.py --demo         Ejecuta la demostración completa (Puntos 1.a-1.e y 2).
  python main.py --interactive  Abre un menú interactivo para pruebas personalizadas.
"""

from __future__ import annotations

import argparse
import base64
import os
import sys
from pathlib import Path

# Garantizar resolución de `src/` al ejecutar directamente con `python main.py`
SRC_DIR = Path(__file__).resolve().parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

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
from sqli_defense import (
    SecureRepository,
    SecurityAuditLogger,
    VulnerableRepository,
    create_lab_database,
)

SEPARATOR = "=" * 78


def _header(title: str) -> None:
    print(f"\n{SEPARATOR}")
    print(f"  {title}")
    print(SEPARATOR)


def run_crypto_demo(message: str = "Transferencia autorizada: $1,500.00 a cuenta 987654") -> None:
    """Demuestra los incisos 1.a, 1.b, 1.c, 1.d y 1.e del laboratorio."""
    _header("PARTE 1: SUITE CRIPTOGRÁFICA MODERNA (NIST SP 800-131A / OWASP A02)")
    print(f"Mensaje de prueba: {message!r}")

    # 1.a Resumen Digital (Message Digest)
    print("\n--- [1.a] Resumen Digital (SHA-256, SHA3-256 y HMAC-SHA256) ---")
    sha256_hex = compute_digest(message, "sha256")
    sha3_hex = compute_digest(message, "sha3_256")
    altered_msg = message + "."
    altered_hex = compute_digest(altered_msg, "sha256")
    hmac_key = os.urandom(32)
    mac_hex = compute_hmac_sha256(message, hmac_key)

    print(f"SHA-256 original : {sha256_hex}")
    print(f"SHA3-256 original: {sha3_hex}")
    print(f"SHA-256 alterado : {altered_hex}  (efecto avalancha por 1 carácter)")
    print(f"Integridad válida (original): {verify_digest(message, sha256_hex)}")
    print(f"Integridad válida (alterado): {verify_digest(altered_msg, sha256_hex)}")
    print(f"HMAC-SHA256      : {mac_hex}")
    print(f"HMAC verificado  : {verify_hmac_sha256(message, hmac_key, mac_hex)}")

    # 1.b Firma Digital (RSA-2048 con RSA-PSS + SHA-256)
    print("\n--- [1.b] Firma Digital (RSA-2048 / RSA-PSS + SHA-256) ---")
    rsa_priv, rsa_pub = generate_rsa_keypair(2048)
    rsa_sig = sign_rsa_pss(message, rsa_priv)
    print(f"Firma (Base64, primeros 64 chars): {base64.b64encode(rsa_sig).decode()[:64]}... ({len(rsa_sig)} bytes)")
    print(f"Verificación con mensaje original: {verify_rsa_pss(message, rsa_sig, rsa_pub)}")
    print(f"Verificación con mensaje alterado: {verify_rsa_pss(altered_msg, rsa_sig, rsa_pub)}")

    # 1.c Cifrado y descifrado con Clave Privada (Simétrico: AES-256-GCM)
    print("\n--- [1.c] Cifrado Simétrico con Clave Privada (AES-256-GCM AEAD) ---")
    aes_key = generate_aes_key()
    aad = b"context=lab-devsecops-v1"
    payload = encrypt_aes_gcm(message, aes_key, associated_data=aad)
    decrypted = decrypt_aes_gcm(payload, aes_key, associated_data=aad)
    print(f"Clave AES-256 (Base64): {base64.b64encode(aes_key).decode()}")
    print(f"Nonce 96-bit  (Base64): {base64.b64encode(payload.nonce).decode()}")
    print(f"Ciphertext+Tag(Base64): {base64.b64encode(payload.ciphertext_with_tag).decode()}")
    print(f"Texto descifrado      : {decrypted!r}")

    # Demostración de detección de manipulación del ciphertext (AEAD)
    tampered_bytes = bytearray(payload.ciphertext_with_tag)
    tampered_bytes[0] ^= 0xFF
    tampered_payload = EncryptedPayload(nonce=payload.nonce, ciphertext_with_tag=bytes(tampered_bytes))
    try:
        decrypt_aes_gcm(tampered_payload, aes_key, associated_data=aad)
        tamper_detected = False
    except InvalidTag:
        tamper_detected = True
    print(f"Detección de manipulación en ciphertext (InvalidTag): {tamper_detected}")

    # 1.d Cifrado y descifrado con Criptografía Asimétrica de Llave Pública (RSA-OAEP)
    print("\n--- [1.d] Cifrado Asimétrico de Llave Pública (RSA-2048 / OAEP-SHA256) ---")
    rsa_ct = encrypt_rsa_oaep(message, rsa_pub)
    rsa_pt = decrypt_rsa_oaep(rsa_ct, rsa_priv)
    print(f"Ciphertext RSA (Base64, primeros 64 chars): {base64.b64encode(rsa_ct).decode()[:64]}... ({len(rsa_ct)} bytes)")
    print(f"Texto descifrado con llave privada        : {rsa_pt!r}")

    # 1.e Firma y verificación con Criptografía de Curvas Elípticas (ECDSA P-256)
    print("\n--- [1.e] Firma Digital con Curvas Elípticas (ECDSA NIST P-256 / SHA-256) ---")
    ecc_priv, ecc_pub = generate_ecc_keypair()
    ecc_sig = sign_ecdsa(message, ecc_priv)
    print(f"Firma ECDSA (Base64): {base64.b64encode(ecc_sig).decode()} ({len(ecc_sig)} bytes vs {len(rsa_sig)} bytes en RSA-2048)")
    print(f"Verificación con mensaje original: {verify_ecdsa(message, ecc_sig, ecc_pub)}")
    print(f"Verificación con mensaje alterado: {verify_ecdsa(altered_msg, ecc_sig, ecc_pub)}")


def run_sqli_demo() -> None:
    """Evidencia la vulnerabilidad de SQL Injection y la contramedida en profundidad."""
    _header("PARTE 2: EVIDENCIA DE SQL INJECTION Y CONTRAMEDIDA (OWASP A03 & A09)")

    conn = create_lab_database(":memory:")
    audit_log_path = Path("logs/security_events.jsonl")
    audit_logger = SecurityAuditLogger(audit_log_path)
    vuln_repo = VulnerableRepository(conn)
    sec_repo = SecureRepository(conn, audit_logger=audit_logger)

    # Escenario 1: Bypass de autenticación (' OR '1'='1' --)
    payload_login = "' OR '1'='1' --"
    print("\n--- [Escenario 1] Bypass de Login con Payload Tautológico ---")
    print(f"Payload inyectado en username: {payload_login!r}")

    v_login = vuln_repo.vulnerable_login(payload_login, "clave_cualquiera")
    print(f"[VULNERABLE] SQL ejecutado : {v_login.executed_sql}")
    print(f"[VULNERABLE] Acceso logrado: {v_login.success} -> Usuarios expuestos: {[u['username'] for u in v_login.rows]}")

    s_login = sec_repo.secure_login(payload_login, "clave_cualquiera")
    print(f"[SEGURO]     Acceso logrado: {s_login.success} | Bloqueado por Guard: {s_login.blocked_by_guard}")
    print(f"[SEGURO]     Reglas        : {s_login.inspection.matched_rules} | Detalle: {s_login.message}")

    # Escenario 2: Extracción de credenciales/usuarios con UNION SELECT
    payload_union = "' UNION SELECT id, username, role, 0.0 FROM users --"
    print("\n--- [Escenario 2] Exfiltración de Tabla `users` vía UNION SELECT ---")
    print(f"Payload inyectado en buscador: {payload_union!r}")

    v_search = vuln_repo.vulnerable_search_products(payload_union)
    print(f"[VULNERABLE] SQL ejecutado   : {v_search.executed_sql}")
    print(f"[VULNERABLE] Filas filtradas : {v_search.rows}")

    s_search = sec_repo.secure_search_products(payload_union)
    print(f"[SEGURO]     Éxito consulta  : {s_search.success} | Bloqueado por Guard: {s_search.blocked_by_guard}")
    print(f"[SEGURO]     Reglas          : {s_search.inspection.matched_rules} | Detalle: {s_search.message}")

    # Escenario 3: Uso legítimo (verificando que no hay falsos positivos)
    print("\n--- [Escenario 3] Validación de Tráfico Legítimo (Sin Falsos Positivos) ---")
    legit_login = sec_repo.secure_login("admin", "Admin$ecure2026!")
    print(f"[SEGURO] Login legítimo (`admin`)             : success={legit_login.success}, user={legit_login.rows}")
    legit_search = sec_repo.secure_search_products("O'Connor")
    print(f"[SEGURO] Búsqueda con apóstrofe (`O'Connor`)  : success={legit_search.success}, resultados={legit_search.rows}")

    print(f"\n[AUDITORÍA OWASP A09] Eventos registrados en `{audit_log_path}`: {len(audit_logger.events)}")
    conn.close()


def run_interactive() -> None:
    """Menú interactivo para probar mensajes y payloads personalizados."""
    conn = create_lab_database(":memory:")
    vuln_repo = VulnerableRepository(conn)
    sec_repo = SecureRepository(conn)

    while True:
        print("\n=== MENÚ INTERACTIVO - LABORATORIO PROGRAMACIÓN SEGURA ===")
        print("1. Ejecutar demostración completa (Suite Cripto + SQLi)")
        print("2. Probar Suite Criptográfica con un mensaje propio")
        print("3. Probar payload de SQL Injection en Login (Vulnerable vs Seguro)")
        print("4. Probar payload de SQL Injection en Búsqueda (Vulnerable vs Seguro)")
        print("0. Salir")

        choice = input("Seleccione una opción: ").strip()
        if choice == "1":
            run_crypto_demo()
            run_sqli_demo()
        elif choice == "2":
            msg = input("Ingrese el mensaje a procesar: ")
            run_crypto_demo(msg)
        elif choice == "3":
            user = input("Username (ej. admin' -- o ' OR '1'='1' --): ")
            pwd = input("Password: ")
            v_res = vuln_repo.vulnerable_login(user, pwd)
            s_res = sec_repo.secure_login(user, pwd)
            print(f"\n[VULNERABLE] SQL: {v_res.executed_sql}")
            print(f"[VULNERABLE] success={v_res.success}, rows={v_res.rows}, error={v_res.error}")
            print(f"[SEGURO]     success={s_res.success}, blocked={s_res.blocked_by_guard}, msg={s_res.message}")
        elif choice == "4":
            term = input("Término de búsqueda (ej. ' UNION SELECT id, username, role, 0 FROM users --): ")
            v_res = vuln_repo.vulnerable_search_products(term)
            s_res = sec_repo.secure_search_products(term)
            print(f"\n[VULNERABLE] SQL: {v_res.executed_sql}")
            print(f"[VULNERABLE] success={v_res.success}, rows={v_res.rows}, error={v_res.error}")
            print(f"[SEGURO]     success={s_res.success}, blocked={s_res.blocked_by_guard}, rows={s_res.rows}, msg={s_res.message}")
        elif choice == "0":
            break
        else:
            print("Opción no válida.")

    conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Laboratorio de Programación Segura (Ciberseguridad & DevSecOps)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--demo", action="store_true", help="Ejecuta la demostración completa automatizada")
    group.add_argument("--interactive", action="store_true", help="Abre el menú interactivo")
    args = parser.parse_args()

    if args.interactive:
        run_interactive()
    else:
        run_crypto_demo()
        run_sqli_demo()


if __name__ == "__main__":
    main()
