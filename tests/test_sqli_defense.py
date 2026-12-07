"""Pruebas de evidencia de vulnerabilidad y mitigación contra SQL Injection (Parte 2)."""

from pathlib import Path

import pytest

from sqli_defense import (
    SecureRepository,
    SecurityAuditLogger,
    VulnerableRepository,
    create_lab_database,
)


@pytest.fixture()
def repos(tmp_path: Path):
    conn = create_lab_database(":memory:")
    logger = SecurityAuditLogger(tmp_path / "audit.jsonl")
    vuln = VulnerableRepository(conn)
    sec = SecureRepository(conn, audit_logger=logger)
    yield vuln, sec, logger
    conn.close()


@pytest.mark.parametrize(
    "payload",
    [
        "' OR '1'='1' --",
        "admin' --",
        "' OR 1=1 --",
        "%27%20OR%201%3D1%20--",
    ],
)
def test_login_sqli_exploits_vulnerable_and_is_blocked_by_secure(repos, payload: str) -> None:
    vuln, sec, logger = repos

    # Evidencia de vulnerabilidad (para payloads sin URL-encoding)
    if "%" not in payload:
        v_res = vuln.vulnerable_login(payload, "wrong_pass")
        assert v_res.success is True
        assert len(v_res.rows) >= 1

    # Contramedida bloquea el ataque y registra evento de auditoría
    s_res = sec.secure_login(payload, "wrong_pass")
    assert s_res.success is False
    assert s_res.blocked_by_guard is True
    assert len(s_res.inspection.matched_rules) >= 1
    assert len(logger.events) >= 1
    assert logger.events[-1]["event_type"] == "SQLI_BLOCKED"


def test_union_select_exfiltrates_users_in_vulnerable_and_is_blocked_in_secure(repos) -> None:
    vuln, sec, logger = repos
    payload = "' UNION SELECT id, username, role, 0.0 FROM users --"

    v_res = vuln.vulnerable_search_products(payload)
    assert v_res.success is True
    exfiltrated_names = [row["name"] for row in v_res.rows]
    assert "admin" in exfiltrated_names

    s_res = sec.secure_search_products(payload)
    assert s_res.success is False
    assert s_res.blocked_by_guard is True
    assert "UNION_INJECTION" in s_res.inspection.matched_rules
    assert s_res.rows == []
    assert logger.events[-1]["event_type"] == "SQLI_BLOCKED"


def test_stacked_and_time_based_payloads_blocked(repos) -> None:
    _, sec, _ = repos
    for payload in [
        "test'; DROP TABLE users; --",
        "admin' AND SLEEP(5) --",
        "test\x00admin",
    ]:
        res = sec.secure_search_products(payload)
        assert res.success is False
        assert res.blocked_by_guard is True


def test_legitimate_operations_succeed_without_false_positives(repos) -> None:
    _, sec, _ = repos

    # Login legítimo correcto
    ok_login = sec.secure_login("admin", "Admin$ecure2026!")
    assert ok_login.success is True
    assert ok_login.blocked_by_guard is False
    assert ok_login.rows[0]["username"] == "admin"

    # Login legítimo con contraseña incorrecta (no debe marcarse como SQLi)
    bad_login = sec.secure_login("admin", "ClaveIncorrecta")
    assert bad_login.success is False
    assert bad_login.blocked_by_guard is False

    # Búsqueda legítima con apóstrofe simple (O'Connor) protegida por consulta parametrizada
    ok_search = sec.secure_search_products("O'Connor")
    assert ok_search.success is True
    assert ok_search.blocked_by_guard is False
    assert len(ok_search.rows) == 1
    assert "O'Connor" in ok_search.rows[0]["name"]
