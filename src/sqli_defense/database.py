"""Base de datos SQLite reproducible para demostrar y mitigar SQL Injection.

Alineado con OWASP Top 10:2025 A02 (Cryptographic Failures): las contraseñas
se almacenan usando KDF `scrypt` con salt aleatorio por usuario, nunca en texto plano.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


def hash_password(password: str, salt: bytes | None = None) -> str:
    """Deriva un hash seguro de contraseña usando scrypt."""
    used_salt = salt if salt is not None else os.urandom(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=used_salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return f"{used_salt.hex()}:{derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verifica una contraseña contra su hash scrypt en tiempo constante."""
    try:
        salt_hex, expected_hex = stored_hash.split(":", 1)
        salt = bytes.fromhex(salt_hex)
    except ValueError:
        return False

    actual = hash_password(password, salt=salt).split(":", 1)[1]
    return hmac.compare_digest(actual, expected_hex)


def create_lab_database(db_path: str = ":memory:") -> sqlite3.Connection:
    """Crea y puebla una base de datos SQLite con usuarios y productos de prueba."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row

    cursor = conn.cursor()
    cursor.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS products;

        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT NOT NULL,
            role TEXT NOT NULL,
            password_hash TEXT NOT NULL
        );

        CREATE TABLE products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            price REAL NOT NULL
        );
        """
    )

    seed_users = [
        ("admin", "admin@devsecops.local", "ADMIN", hash_password("Admin$ecure2026!")),
        ("maria_dev", "maria@devsecops.local", "DEVELOPER", hash_password("Maria#Dev2026")),
        ("carlos_ops", "carlos@devsecops.local", "ANALYST", hash_password("Carlos@Sec2026")),
    ]
    cursor.executemany(
        "INSERT INTO users (username, email, role, password_hash) VALUES (?, ?, ?, ?)",
        seed_users,
    )

    seed_products = [
        ("Hardware Security Module Mini", "Criptografía", 499.00),
        ("YubiKey 5C NFC", "Autenticación MFA", 65.00),
        ("Guía OWASP ASVS", "Documentación", 35.00),
        ("Firewall Appliance Pro", "Red", 890.00),
        ("O'Connor Crypto Handbook", "Documentación", 42.50),
    ]
    cursor.executemany(
        "INSERT INTO products (name, category, price) VALUES (?, ?, ?)",
        seed_products,
    )

    conn.commit()
    return conn
