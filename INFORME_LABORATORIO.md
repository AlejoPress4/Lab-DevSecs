# Informe de Laboratorio: Programación Segura (Ciberseguridad y DevSecOps)

**Asignatura:** Seguridad Informática  
**Tema:** Suite Criptográfica Moderna y Defensa en Profundidad contra SQL Injection  
**Lenguaje y Stack:** Python 3.14, PyCA `cryptography 51.0.1`, `sqlite3`, `pytest 9.2.0`  
**Fecha:** Diciembre 2026  

---

## 1. Objetivos

1. **Diseñar e implementar una suite criptográfica segura en Python** que cubra integridad, confidencialidad, autenticidad y no repudio mediante:
   - **1.a** Resumen Digital (*Message Digest*) y autenticación de mensajes (*HMAC*).
   - **1.b** Firma Digital (generación y verificación con RSA-PSS).
   - **1.c** Cifrado y descifrado simétrico con clave privada (AES-256-GCM).
   - **1.d** Cifrado y descifrado asimétrico con llave pública (RSA-OAEP).
   - **1.e** Firma y verificación mediante Criptografía de Curvas Elípticas (ECDSA NIST P-256).
2. **Construir un módulo de evidencia y prevención de ataques de SQL Injection**, demostrando de forma controlada la explotación de consultas vulnerables y su mitigación mediante **defensa en profundidad** (consultas parametrizadas, filtro de anomalías/lista blanca y auditoría de eventos).
3. **Auditar críticamente los insumos del curso** (`JAVA_Security.pdf`, `OWASP2025.pdf` y `CloudSecurity.pdf`) contrastando primitivas heredadas frente a estándares actuales de **NIST**, **IETF RFC** y **OWASP**.

---

## 2. Análisis Crítico de los Insumos y Marco Normativo

Al revisar los tres documentos base del curso desde una perspectiva **DevSecOps**, se establecen las siguientes decisiones de diseño:

### 2.1 Auditoría de `JAVA_Security.pdf` frente a Estándares Vigentes (NIST / OWASP A02)

El material de referencia `JAVA_Security.pdf` ilustra correctamente los conceptos fundamentales de integridad, confidencialidad y firma digital, pero emplea algoritmos clásicos que hoy están **deprecados o rotos** y constituyen una vulnerabilidad de tipo **OWASP Top 10:2025 — #2 Cryptographic Failures**:

| Requisito | Algoritmo en `JAVA_Security.pdf` | Vulnerabilidad / Estado Actual | Estándar Implementado en el Lab | Norma Verificada |
| :--- | :--- | :--- | :--- | :--- |
| **1.a Resumen Digital** | `MD5` (128 bits) | Vulnerable a colisiones prácticas; prohibido para integridad criptográfica. | **SHA-256**, **SHA3-256** y **HMAC-SHA256** | NIST SP 800-131A Rev. 2 |
| **1.b Firma Digital** | `MD5WithRSA` (1024 bits) | Hash roto y módulo RSA de 1024 bits por debajo del mínimo de seguridad. | **RSA-2048 con RSA-PSS + SHA-256** | RFC 8017 / NIST SP 800-131A Rev. 2 |
| **1.c Cifrado Simétrico** | `DES/ECB/PKCS5Padding` (56 bits) | Clave de 56 bits rompible por fuerza bruta; modo ECB preserva patrones y carece de autenticación. | **AES-256-GCM (AEAD)** con *nonce* CSPRNG de 96 bits | NIST SP 800-38D |
| **1.d Cifrado Asimétrico** | `RSA/ECB/PKCS1Padding` (1024 bits) | Relleno PKCS#1 v1.5 vulnerable a ataques de oráculo de relleno (Bleichenbacher). | **RSA-2048 con OAEP (`MGF1-SHA256`)** | RFC 8017 |
| **1.e Curvas Elípticas** | *No incluido en el PDF* | — | **ECDSA sobre NIST P-256 (`SECP256R1`) + SHA-256** | NIST FIPS 186-5 |

### 2.2 Articulación con `OWASP2025.pdf` y `CloudSecurity.pdf`

- **OWASP #2 — Cryptographic Failures**: Todas las claves se generan con CSPRNG del sistema operativo (`os.urandom`), las contraseñas en base de datos se protegen con KDF `scrypt` + *salt* aleatorio por usuario (nunca en texto plano) y se utilizan esquemas autenticados (AES-GCM, HMAC) con comparación en tiempo constante (`hmac.compare_digest`).
- **OWASP #3 — Injection**: Se evidencia exactamente el vector `' OR '1'='1' --` citado en el insumo, además de exfiltración mediante `UNION SELECT`, y se mitiga con **consultas parametrizadas** (*Prepared Statements*) más validación por lista blanca y detección heurística de anomalías.
- **OWASP #9 — Security Logging and Monitoring Failures** y **`CloudSecurity.pdf` (§4 Protección de Datos y §6 Monitoreo y Auditoría)**: Todo intento bloqueado de inyección SQL genera un evento estructurado en formato JSON Lines (`logs/security_events.jsonl`), habilitando su ingesta en un SIEM en entornos de nube.

---

## 3. Arquitectura de la Solución

```mermaid
flowchart TD
    CLI["main.py (CLI: --demo / --interactive)"]

    subgraph P1 ["Parte 1: Suite Criptográfica (src/crypto_suite/)"]
        MD["digest.py<br/>SHA-256 / SHA3-256 / HMAC-SHA256"]
        ASYM["asymmetric.py<br/>RSA-2048 PSS (Firma) y OAEP (Cifrado)"]
        SYM["symmetric.py<br/>AES-256-GCM (AEAD)"]
        ECC["ecc.py<br/>ECDSA NIST P-256 (SECP256R1)"]
    end

    subgraph P2 ["Parte 2: Defensa SQL Injection (src/sqli_defense/)"]
        DB["database.py<br/>SQLite + usuarios (scrypt)"]
        VULN["vulnerable_repo.py<br/>Evidencia controlada de SQLi"]
        GUARD["sqli_guard.py<br/>Allow-list + Detector de anomalías"]
        SEC["secure_repo.py<br/>Consultas Parametrizadas (?)"]
        LOG["audit_logger.py<br/>Logs JSONL (OWASP A09)"]
    end

    CLI --> P1
    CLI --> P2
    VULN --> DB
    SEC --> GUARD
    GUARD --> LOG
    SEC --> DB
```

---

## 4. Desarrollo de la Parte 1: Suite Criptográfica

La suite se implementó sobre la librería auditada **`cryptography` (PyCA)**, cuya capa criptográfica utiliza OpenSSL y Rust para prevenir errores de memoria y fugas de canal lateral.

### 4.1 Resumen Digital — Inciso 1.a (`src/crypto_suite/digest.py`)
- Implementa `compute_digest()` con **SHA-256** y **SHA3-256** para garantizar **integridad** (efecto avalancha: modificar un solo carácter cambia por completo el resumen de 256 bits).
- Incluye `verify_digest()` con `hmac.compare_digest()` para evitar ataques de temporización (*timing attacks*) y `compute_hmac_sha256()` para integridad autenticada con clave compartida.

### 4.2 Firma Digital — Inciso 1.b (`src/crypto_suite/asymmetric.py`)
- Genera pares de claves **RSA-2048** (rechazando explícitamente tamaños inseguros `< 2048` bits).
- Firma mensajes con la llave privada mediante **RSA-PSS + SHA-256** (`salt_length=MAX_LENGTH`) y verifica con la llave pública, garantizando **autenticidad, integridad y no repudio**.

### 4.3 Cifrado y Descifrado Simétrico con Clave Privada — Inciso 1.c (`src/crypto_suite/symmetric.py`)
- Utiliza **AES-256-GCM (AEAD)** con clave de 256 bits y *nonce* aleatorio irrepetible de 96 bits (`os.urandom(12)`).
- Soporta datos autenticados adicionales (*AAD*, ej. `context=lab-devsecops-v1`). Si un atacante modifica un solo bit del texto cifrado o del AAD, la verificación de la etiqueta GCM falla inmediatamente con `InvalidTag`.

### 4.4 Cifrado Asimétrico de Llave Pública — Inciso 1.d (`src/crypto_suite/asymmetric.py`)
- Cifra con la llave pública usando **RSA-2048 + OAEP (`MGF1(SHA-256)`, `SHA-256`)** y descifra exclusivamente con la llave privada.
- Al ser un esquema probabilístico, cifrar dos veces el mismo texto plano produce textos cifrados diferentes, impidiendo ataques de texto plano elegido. En arquitecturas Cloud (`CloudSecurity.pdf`), este patrón se combina con AES-GCM en *envelope encryption* (KMS).

### 4.5 Firma Digital con Curvas Elípticas (ECC) — Inciso 1.e (`src/crypto_suite/ecc.py`)
- Implementa **ECDSA** sobre la curva estándar **NIST P-256 (`SECP256R1`)** con **SHA-256**.
- Ventaja evidenciada: una firma ECDSA P-256 ocupa **~70 bytes** frente a **256 bytes** en RSA-2048, ofreciendo un nivel de seguridad equivalente (~128 bits) con menor costo computacional y de ancho de banda.

---

## 5. Desarrollo de la Parte 2: Evidencia y Mitigación de SQL Injection

### 5.1 Escenario Vulnerable Controlado (`src/sqli_defense/vulnerable_repo.py`)
Para evidenciar el riesgo **OWASP A03 (Injection)**, se implementaron dos consultas vulnerables por concatenación directa:

```python
# Ejemplo vulnerable (NUNCA usar en producción)
sql = (
    "SELECT id, username, email, role FROM users "
    f"WHERE username = '{username}' AND password_hash = '{password}'"
)
```

Al recibir el payload `' OR '1'='1' --` en `username`, la sentencia ejecutada se transforma en:

```sql
SELECT id, username, email, role FROM users
WHERE username = '' OR '1'='1' --' AND password_hash = 'clave_cualquiera'
```

El comentario `--` anula la verificación de contraseña y la tautología `'1'='1'` devuelve **todos los registros de la tabla `users`**, logrando un *bypass* total de autenticación. De igual forma, en el buscador de productos, el payload `' UNION SELECT id, username, role, 0.0 FROM users --` logra **exfiltrar la tabla completa de usuarios y sus roles**.

### 5.2 Contramedida en Defensa en Profundidad (`sqli_guard.py`, `secure_repo.py`, `audit_logger.py`)

Siguiendo la guía **OWASP SQL Injection Prevention Cheat Sheet**, se implementaron tres capas complementarias:

1. **Capa 1 — Consultas Parametrizadas (*Prepared Statements*, defensa primaria obligatoria):**
   ```python
   cursor = self.conn.execute(
       "SELECT id, username, email, role, password_hash FROM users WHERE username = ?",
       (inspection.normalized_input,),
   )
   ```
   El motor SQLite compila la estructura SQL por separado y trata el parámetro estrictamente como dato literal, haciendo imposible alterar la sintaxis de la consulta (incluso con entradas legítimas que contienen apóstrofes como `O'Connor`).

2. **Capa 2 — Filtrado de Anomalías y Lista Blanca (`SQLiGuard`):**
   - **Normalización**: aplica decodificación URL (`unquote`) para frustrar evasiones como `%27%20OR%201%3D1%20--`, controla longitud máxima y bloquea *null bytes* (`\x00`).
   - **Detección de firmas anómalas**: identifica comentarios SQL (`--`, `#`, `/* */`), tautologías booleanas (`OR 1=1`, `' OR '1'='1`), inyecciones `UNION SELECT`, *stacked queries* (`; DROP TABLE`), palabras DDL/DML peligrosas y ataques *time-based blind* (`SLEEP`, `WAITFOR DELAY`).
   - **Validación por lista blanca (*Allow-listing*)**: restringe el formato permitido según el contexto del campo (`username` vs. `search_term`), evitando falsos positivos en búsquedas legítimas.

3. **Capa 3 — Registro y Auditoría de Seguridad (`SecurityAuditLogger`):**
   Cada intento bloqueado se persiste en `logs/security_events.jsonl` con marca de tiempo UTC, severidad, endpoint, vista previa de la entrada y reglas activadas.

---

## 6. Evidencias de Ejecución y Resultados de Pruebas

### 6.1 Ejecución de la Demostración Completa (`python main.py --demo`)

```text
==============================================================================
  PARTE 1: SUITE CRIPTOGRÁFICA MODERNA (NIST SP 800-131A / OWASP A02)
==============================================================================
Mensaje de prueba: 'Transferencia autorizada: $1,500.00 a cuenta 987654'

--- [1.a] Resumen Digital (SHA-256, SHA3-256 y HMAC-SHA256) ---
SHA-256 original : cffdab3e3b373eb3ca2e09b0bba82a54a66f34cbf53a69f5c8f011f8eae6c59c
SHA3-256 original: c3de495e5633aca287034953a0cbdb4765b0c82d03ceb96838937f585256014c
SHA-256 alterado : 7404f3336af3820cc22ccc02e19c98d277229d0270b4970f8e97f061c6308c52  (efecto avalancha por 1 carácter)
Integridad válida (original): True
Integridad válida (alterado): False
HMAC-SHA256      : 5180f451345e7f116fd529a5109f305e6daeb2789ca53f142307de7db11f27e6
HMAC verificado  : True

--- [1.b] Firma Digital (RSA-2048 / RSA-PSS + SHA-256) ---
Firma (Base64, primeros 64 chars): UY1khq59GPESimF7w7+7Mf7DpvceSoy4t/bepMldFzLI980p/mKZSFOceKnQruXJ... (256 bytes)
Verificación con mensaje original: True
Verificación con mensaje alterado: False

--- [1.c] Cifrado Simétrico con Clave Privada (AES-256-GCM AEAD) ---
Clave AES-256 (Base64): ZL+oWv43vV89gGUxOZ7+Ykgajbn6RtIEmn6F0adqYg0=
Nonce 96-bit  (Base64): gHNjJtws+YR3rxq/
Ciphertext+Tag(Base64): gHfcOJNSX1osmdg4/rOtM1bnM5rW/jYGgbL8pEZ9OY+x+8Yq8qkMsZ6QsjLub3fHq+K+BQBTRoKZ/ej7NU/BsG4eiw==
Texto descifrado      : 'Transferencia autorizada: $1,500.00 a cuenta 987654'
Detección de manipulación en ciphertext (InvalidTag): True

--- [1.d] Cifrado Asimétrico de Llave Pública (RSA-2048 / OAEP-SHA256) ---
Ciphertext RSA (Base64, primeros 64 chars): RQdMqaJDBQUGkYW2dV8s0PznahhYRL8u+kHy9Vkisi9ahw3em4BYu+AHZeoxaDYO... (256 bytes)
Texto descifrado con llave privada        : 'Transferencia autorizada: $1,500.00 a cuenta 987654'

--- [1.e] Firma Digital con Curvas Elípticas (ECDSA NIST P-256 / SHA-256) ---
Firma ECDSA (Base64): MEQCIA2g2spXrO3a9IDz9cZNEzBnoBbsCIXcIaRHGNgido4ZAiAHAZxpzlevAjZh7PCSmMK2XXkJgktyiHSO8/UhYHJ75w== (70 bytes vs 256 bytes en RSA-2048)
Verificación con mensaje original: True
Verificación con mensaje alterado: False

==============================================================================
  PARTE 2: EVIDENCIA DE SQL INJECTION Y CONTRAMEDIDA (OWASP A03 & A09)
==============================================================================

--- [Escenario 1] Bypass de Login con Payload Tautológico ---
Payload inyectado en username: "' OR '1'='1' --"
[VULNERABLE] SQL ejecutado : SELECT id, username, email, role FROM users WHERE username = '' OR '1'='1' --' AND password_hash = 'clave_cualquiera'
[VULNERABLE] Acceso logrado: True -> Usuarios expuestos: ['admin', 'maria_dev', 'carlos_ops']
[SEGURO]     Acceso logrado: False | Bloqueado por Guard: True
[SEGURO]     Reglas        : ('SQL_COMMENT', 'BOOLEAN_TAUTOLOGY', 'SUSPICIOUS_QUOTE_CHAIN')

--- [Escenario 2] Exfiltración de Tabla `users` vía UNION SELECT ---
Payload inyectado en buscador: "' UNION SELECT id, username, role, 0.0 FROM users --"
[VULNERABLE] SQL ejecutado   : SELECT id, name, category, price FROM products WHERE name LIKE '%' UNION SELECT id, username, role, 0.0 FROM users --%'
[VULNERABLE] Filas filtradas : [... {'id': 1, 'name': 'admin', 'category': 'ADMIN', 'price': 0.0}, {'id': 2, 'name': 'maria_dev', 'category': 'DEVELOPER', 'price': 0.0}, ...]
[SEGURO]     Éxito consulta  : False | Bloqueado por Guard: True
[SEGURO]     Reglas          : ('SQL_COMMENT', 'UNION_INJECTION', 'SUSPICIOUS_QUOTE_CHAIN')

--- [Escenario 3] Validación de Tráfico Legítimo (Sin Falsos Positivos) ---
[SEGURO] Login legítimo (`admin`)             : success=True, user=[{'id': 1, 'username': 'admin', 'email': 'admin@devsecops.local', 'role': 'ADMIN'}]
[SEGURO] Búsqueda con apóstrofe (`O'Connor`)  : success=True, resultados=[{'id': 5, 'name': "O'Connor Crypto Handbook", 'category': 'Documentación', 'price': 42.5}]

[AUDITORÍA OWASP A09] Eventos registrados en `logs/security_events.jsonl`: 2
```

### 6.2 Evidencia de Auditoría Estructurada (`logs/security_events.jsonl`)

```json
{"timestamp_utc": "2026-12-07T17:41:34.996493+00:00", "event_type": "SQLI_BLOCKED", "severity": "HIGH", "endpoint": "secure_login", "details": {"field": "username", "raw_input_preview": "' OR '1'='1' --", "matched_rules": ["SQL_COMMENT", "BOOLEAN_TAUTOLOGY", "SUSPICIOUS_QUOTE_CHAIN"], "reason": "Posible intento de SQL Injection detectado (SQL_COMMENT, BOOLEAN_TAUTOLOGY, SUSPICIOUS_QUOTE_CHAIN)."}}
{"timestamp_utc": "2026-12-07T17:41:34.996903+00:00", "event_type": "SQLI_BLOCKED", "severity": "HIGH", "endpoint": "secure_search_products", "details": {"field": "search_term", "raw_input_preview": "' UNION SELECT id, username, role, 0.0 FROM users --", "matched_rules": ["SQL_COMMENT", "UNION_INJECTION", "SUSPICIOUS_QUOTE_CHAIN"], "reason": "Posible intento de SQL Injection detectado (SQL_COMMENT, UNION_INJECTION, SUSPICIOUS_QUOTE_CHAIN)."}}
```

### 6.3 Resultados de la Suite de Pruebas Automatizadas (`pytest -v`)

Se ejecutaron **14 pruebas automatizadas** (7 de criptografía y 7 de seguridad contra SQLi), aprobando el **100 %** en 0.89 segundos:

- Integridad y efecto avalancha (`SHA-256`, `SHA3-256`) y autenticación (`HMAC-SHA256`).
- Firma y verificación `RSA-PSS` (validación positiva, rechazo de mensaje alterado y rechazo de llave incorrecta) + rechazo de claves débiles (`< 2048` bits).
- Cifrado autenticado `AES-256-GCM` y detección de manipulación de 1 bit (`InvalidTag`) o de *AAD*.
- Cifrado probabilístico `RSA-OAEP` con ida y vuelta completa.
- Firma y verificación `ECDSA NIST P-256`.
- Explotación verificada en `VulnerableRepository` y bloqueo total en `SecureRepository` para `' OR '1'='1' --`, `admin' --`, `' OR 1=1 --`, `%27%20OR%201%3D1%20--`, `UNION SELECT`, *stacked queries*, `SLEEP(5)` y *null bytes*, sin falsos positivos sobre `admin` ni sobre `O'Connor`.

---

## 7. Conclusiones (Perspectiva DevSecOps)

1. **La criptografía segura requiere estándares actuales y primitivas autenticadas**: migrar de ejemplos heredados (`MD5`, `DES/ECB`, `RSA-1024 PKCS#1 v1.5`) hacia `SHA-256`, `AES-256-GCM`, `RSA-2048 OAEP/PSS` y `ECDSA P-256` elimina fallas críticas clasificadas en **OWASP A02**.
2. **La parametrización es la defensa primaria contra SQL Injection**: ningún filtro de expresiones regulares reemplaza a las consultas parametrizadas, pero combinarlas con `SQLiGuard` (*allow-listing* + detección de anomalías) y auditoría JSONL materializa el principio de **defensa en profundidad** y **visibilidad de incidentes (OWASP A09)**.
3. **Las pruebas de seguridad automatizadas integran DevSecOps en el ciclo de desarrollo**: contar con una batería `pytest` que verifica tanto primitivas criptográficas como vectores de ataque permite detectar regresiones de seguridad de forma continua en pipelines CI/CD.

---

## 8. Referencias Bibliográficas Verificadas

1. **NIST SP 800-131A Revision 2** — *Transitioning the Use of Cryptographic Algorithms and Key Lengths*. National Institute of Standards and Technology. Disponible en: https://csrc.nist.gov/pubs/sp/800/131a/r2/final (DOI: https://doi.org/10.6028/NIST.SP.800-131Ar2)
2. **NIST SP 800-38D** — *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*. National Institute of Standards and Technology. Disponible en: https://csrc.nist.gov/pubs/sp/800/38/d/final
3. **NIST FIPS 186-5** — *Digital Signature Standard (DSS)* (ECDSA / RSA). National Institute of Standards and Technology. Disponible en: https://csrc.nist.gov/pubs/fips/186-5/final
4. **IETF RFC 8017** — *PKCS #1: RSA Cryptography Specifications Version 2.2 (RSA-OAEP y RSA-PSS)*. Internet Engineering Task Force. Disponible en: https://datatracker.ietf.org/doc/html/rfc8017
5. **OWASP Cheat Sheet Series** — *SQL Injection Prevention Cheat Sheet*. Open Worldwide Application Security Project. Disponible en: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
6. **PyCA `cryptography` Documentation** — *Python Cryptographic Authority Official Documentation*. Disponible en: https://cryptography.io/en/latest/
7. **Insumos del curso (Seguridad Informática)** — *Seguridad en Java* (Gustavo A. Isaza E.), *OWASP Top 10 – 2025* y *Fundamentos y Arquitectura de Seguridad en la Computación en la Nube*.
