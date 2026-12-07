# Laboratorio de Programación Segura — Seguridad Informática (DevSecOps)

Implementación en **Python 3** de una **Suite Criptográfica moderna** (Parte 1) y un **Módulo de Evidencia y Defensa en Profundidad contra SQL Injection** (Parte 2), alineados con estándares verificados de **NIST**, **OWASP Top 10:2025** y **Cloud Security**.

## Estructura del Proyecto

```text
Lab DevSecs/
├── main.py                          # CLI (--demo e --interactive)
├── requirements.txt                 # Dependencias (cryptography, pytest)
├── pyproject.toml                   # Configuración del proyecto y pytest
├── INFORME_LABORATORIO.md           # Informe académico listo para exportar a PDF
├── README.md                        # Documentación técnica rápida
├── src/
│   ├── crypto_suite/
│   │   ├── digest.py                # 1.a Resumen Digital (SHA-256, SHA3-256, HMAC-SHA256)
│   │   ├── asymmetric.py            # 1.b Firma Digital (RSA-PSS) y 1.d Cifrado (RSA-OAEP)
│   │   ├── symmetric.py             # 1.c Cifrado Simétrico (AES-256-GCM AEAD)
│   │   └── ecc.py                   # 1.e Firma Digital ECC (ECDSA NIST P-256)
│   └── sqli_defense/
│       ├── database.py              # SQLite + contraseñas protegidas con scrypt
│       ├── vulnerable_repo.py       # Evidencia controlada de SQL Injection
│       ├── sqli_guard.py            # Filtro allow-list + detector de anomalías SQLi
│       ├── secure_repo.py           # Consultas parametrizadas + SQLiGuard
│       └── audit_logger.py          # Auditoría estructurada JSONL (OWASP A09)
└── tests/
    ├── test_crypto_suite.py         # Pruebas unitarias y de manipulación criptográfica
    └── test_sqli_defense.py         # Pruebas de explotación controlada y bloqueo
```

## Instalación y Ejecución

```bash
# 1. Crear y activar entorno virtual
python3 -m venv .venv
source .venv/bin/activate

# 2. Instalar dependencias
pip install -r requirements.txt

# 3. Ejecutar demostración completa (Puntos 1.a–1.e y Parte 2)
python main.py --demo

# 4. Ejecutar modo interactivo (mensajes y payloads propios)
python main.py --interactive

# 5. Ejecutar suite de pruebas automatizadas
pytest -v
```

## Resumen de Algoritmos y Contramedidas

| Módulo | Estándar Aplicado | Reemplaza (Insumo Legacy) | Referencia |
| :--- | :--- | :--- | :--- |
| **1.a Resumen Digital** | `SHA-256` / `SHA3-256` / `HMAC-SHA256` | `MD5`, `SHA-1` | NIST SP 800-131A Rev. 2 |
| **1.b Firma Digital** | `RSA-2048` + `RSA-PSS` + `SHA-256` | `MD5WithRSA` (1024 bits) | RFC 8017 / OWASP A02 |
| **1.c Cifrado Simétrico** | `AES-256-GCM` (AEAD, nonce 96 bits) | `DES/ECB/PKCS5Padding` | NIST SP 800-38D |
| **1.d Cifrado Asimétrico** | `RSA-2048` + `OAEP (MGF1-SHA256)` | `RSA/ECB/PKCS1Padding` | RFC 8017 |
| **1.e Curvas Elípticas** | `ECDSA` sobre `SECP256R1` (NIST P-256) | *(Nuevo en el lab)* | FIPS 186-5 |
| **2. Defensa SQLi** | Prepared Statements (`?`) + `SQLiGuard` + JSONL Audit | Concatenación SQL directa | OWASP SQLi Cheat Sheet / OWASP A03 & A09 |

## Exportación del Informe a PDF

El archivo [`INFORME_LABORATORIO.md`](./INFORME_LABORATORIO.md) está estructurado para exportarse directamente a PDF desde VS Code (*Markdown PDF*), Typora, Obsidian o Pandoc:

```bash
pandoc INFORME_LABORATORIO.md -o INFORME_LABORATORIO.pdf --toc
```
