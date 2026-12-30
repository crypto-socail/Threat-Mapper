import asyncio
import os
import sys
from unittest.mock import AsyncMock, MagicMock, patch

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("JWT_SECRET_KEY", "t9K4mR8wQ2vX6zB1nL5cF3jH7pY0dG8sA2eU9iO4kM")
os.environ.setdefault("SIEM_ENCRYPTION_KEY", "z7Q4wN8bV2xC5mK1pD6fS9gT3hJ0rL4yU8vE2aM6qP")
os.environ.setdefault("ORG_CREATION_SECRET", "OrgAdminSecret_9xP4mQ7vR2kL8nW5")

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "backend"))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import auth
import connectors
import engine
import jobs
import main as main_mod
import models
from database import Base, get_db


@pytest.fixture()
def isolated_db():
    test_engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    Base.metadata.create_all(bind=test_engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    main_mod.app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestingSessionLocal
    finally:
        main_mod.app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=test_engine)


def _create_org_and_admin(client: TestClient, name: str, username: str):
    admin_hdr = {"X-Admin-Key": os.environ["ORG_CREATION_SECRET"]}
    org_resp = client.post("/api/organizations", json={"name": name}, headers=admin_hdr)
    assert org_resp.status_code == 200, org_resp.text
    org_data = org_resp.json()
    reg_resp = client.post(
        "/api/auth/register",
        json={
            "username": username,
            "password": "StrongPassword123!",
            "org_id": org_data["org_id"],
            "invite_token": org_data["initial_admin_invite_token"],
        },
    )
    assert reg_resp.status_code == 200, reg_resp.text
    reg_data = reg_resp.json()
    return org_data, reg_data, {"Authorization": f"Bearer {reg_data['access_token']}"}


# --- A1: Fail-fast secret validation ---
def test_a1_validate_security_config(monkeypatch):
    valid_jwt = "k9X2mP7qR4vW8zB3nL6cF1jH5tY0dG2sA9eU4iO7"
    valid_siem = "z7Q4wN8bV2xC5mK1pD6fS9gT3hJ0rL4yU8vE2aM6"

    # Missing JWT_SECRET_KEY
    monkeypatch.setenv("JWT_SECRET_KEY", "")
    monkeypatch.setenv("SIEM_ENCRYPTION_KEY", valid_siem)
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        auth.validate_security_config()

    # Too-short JWT_SECRET_KEY
    monkeypatch.setenv("JWT_SECRET_KEY", "short_key_123")
    with pytest.raises(RuntimeError, match="too short"):
        auth.validate_security_config()

    # Placeholder JWT_SECRET_KEY
    for bad in [
        "generate_a_random_secure_string_here_12345",
        "changeme_123456789012345678901234567890",
        "your_jwt_secret_key_here_123456789012345",
        "threatmapper_super_secure_jwt_secret_key_2026_at_least_32_bytes",
    ]:
        monkeypatch.setenv("JWT_SECRET_KEY", bad)
        with pytest.raises(RuntimeError, match="placeholder"):
            auth.validate_security_config()

    # Missing SIEM_ENCRYPTION_KEY (no fallback to JWT_SECRET_KEY)
    monkeypatch.setenv("JWT_SECRET_KEY", valid_jwt)
    monkeypatch.setenv("SIEM_ENCRYPTION_KEY", "")
    with pytest.raises(RuntimeError, match="SIEM_ENCRYPTION_KEY"):
        auth.validate_security_config()

    # Placeholder SIEM_ENCRYPTION_KEY
    monkeypatch.setenv("SIEM_ENCRYPTION_KEY", "replace_with_a_random_32_byte_siem_encryption_key")
    with pytest.raises(RuntimeError, match="SIEM_ENCRYPTION_KEY"):
        auth.validate_security_config()

    # Valid distinct keys pass and roundtrip cleanly
    monkeypatch.setenv("SIEM_ENCRYPTION_KEY", valid_siem)
    auth.validate_security_config()
    tok = auth.create_access_token({"sub": "alice", "org_id": 1, "role": "admin"})
    assert auth.decode_access_token(tok)["sub"] == "alice"
    ct = auth.encrypt_secret("splunk-token-abc")
    assert ct != "splunk-token-abc" and auth.decrypt_secret(ct) == "splunk-token-abc"


# --- A3: Fail-closed organization creation ---
def test_a3_org_creation_fail_closed(isolated_db, monkeypatch):
    client = TestClient(main_mod.app)

    monkeypatch.delenv("ORG_CREATION_SECRET", raising=False)
    r_unset = client.post("/api/organizations", json={"name": "Acme SOC"})
    assert r_unset.status_code == 503

    monkeypatch.setenv("ORG_CREATION_SECRET", "your_org_secret_99999")
    r_ph = client.post("/api/organizations", json={"name": "Acme SOC"}, headers={"X-Admin-Key": "your_org_secret_99999"})
    assert r_ph.status_code == 503

    monkeypatch.setenv("ORG_CREATION_SECRET", "ShortKey123!")
    r_short = client.post("/api/organizations", json={"name": "Acme SOC"}, headers={"X-Admin-Key": "ShortKey123!"})
    assert r_short.status_code == 503

    valid_secret = "OrgAdminKey_9xP4mQ7vR2kL8nW5"
    monkeypatch.setenv("ORG_CREATION_SECRET", valid_secret)
    assert client.post("/api/organizations", json={"name": "Acme SOC"}).status_code == 403
    assert client.post("/api/organizations", json={"name": "Acme SOC"}, headers={"X-Admin-Key": "WrongKey1234567890"}).status_code == 403

    r_ok = client.post("/api/organizations", json={"name": "Acme SOC"}, headers={"X-Admin-Key": valid_secret})
    assert r_ok.status_code == 200
    assert "initial_admin_invite_token" in r_ok.json()


# --- A2: Invite-only / admin-approval registration ---
def test_a2_invite_and_admin_approval_workflow(isolated_db):
    client = TestClient(main_mod.app)
    org1, admin1, hdr1 = _create_org_and_admin(client, "Org One", "org1_admin")
    org2, _, _ = _create_org_and_admin(client, "Org Two", "org2_admin")
    org1_id, org2_id = org1["org_id"], org2["org_id"]

    # Initial invite cannot be reused
    reuse = client.post(
        "/api/auth/register",
        json={
            "username": "org1_dup",
            "password": "StrongPassword123!",
            "org_id": org1_id,
            "invite_token": org1["initial_admin_invite_token"],
        },
    )
    assert reuse.status_code == 400

    # Self-registration without invite -> 202 pending_approval, no JWT, login blocked with 403
    pending = client.post(
        "/api/auth/register",
        json={"username": "pending_user", "password": "StrongPassword123!", "org_id": org1_id},
    )
    assert pending.status_code == 202
    assert pending.json()["status"] == "pending_approval"
    assert "access_token" not in pending.json()
    pending_id = pending.json()["user_id"]

    assert client.post("/api/auth/login", json={"username": "pending_user", "password": "StrongPassword123!"}).status_code == 403

    # Org 1 admin lists and approves pending user -> login succeeds
    listed = client.get(f"/api/organizations/{org1_id}/users/pending", headers=hdr1)
    assert listed.status_code == 200
    assert any(u["id"] == pending_id for u in listed.json()["pending_users"])

    approved = client.patch(f"/api/users/{pending_id}/approve", headers=hdr1)
    assert approved.status_code == 200 and approved.json()["is_active"] is True

    login_ok = client.post("/api/auth/login", json={"username": "pending_user", "password": "StrongPassword123!"})
    assert login_ok.status_code == 200 and login_ok.json()["role"] == "analyst"
    analyst_hdr = {"Authorization": f"Bearer {login_ok.json()['access_token']}"}

    # Cross-org admin and non-admin analyst rejected with 403
    org2_pending = client.post(
        "/api/auth/register",
        json={"username": "org2_pending", "password": "StrongPassword123!", "org_id": org2_id},
    )
    assert org2_pending.status_code == 202
    org2_pending_id = org2_pending.json()["user_id"]

    assert client.post(f"/api/organizations/{org2_id}/invites", json={"role": "analyst"}, headers=hdr1).status_code == 403
    assert client.patch(f"/api/users/{org2_pending_id}/approve", headers=hdr1).status_code == 403
    assert client.post(f"/api/organizations/{org1_id}/invites", json={"role": "analyst"}, headers=analyst_hdr).status_code == 403
    assert client.patch(f"/api/users/{pending_id}/approve", headers=analyst_hdr).status_code == 403


# --- A4 & B6: Multi-company escalation alerts & tenant-isolated IOCRecord cache ---
def test_a4_and_b6_multi_org_alerts_and_tenant_cache(isolated_db):
    client = TestClient(main_mod.app)
    org1, _, hdr1 = _create_org_and_admin(client, "Alpha Corp", "alpha_admin")
    org2, _, hdr2 = _create_org_and_admin(client, "Beta Corp", "beta_admin")
    org1_id, org2_id = org1["org_id"], org2["org_id"]

    db = isolated_db()
    db.add_all([
        models.SiemConfigRecord(
            org_id=org1_id, siem_type="splunk",
            endpoint_url="https://splunk-a.example.com:8088/services/collector",
            auth_token=auth.encrypt_secret("tok-a"), sync_mode="push",
        ),
        models.SiemConfigRecord(
            org_id=org2_id, siem_type="splunk",
            endpoint_url="https://splunk-b.example.com:8088/services/collector",
            auth_token=auth.encrypt_secret("tok-b"), sync_mode="push",
        ),
        models.WatchlistRecord(org_id=org1_id, ioc_value="1.2.3.4", ioc_type="ip", last_verdict="benign", last_score=0.0),
        models.WatchlistRecord(org_id=org2_id, ioc_value="1.2.3.4", ioc_type="ip", last_verdict="benign", last_score=0.0),
    ])
    db.commit()
    db.close()

    mal_res = lambda s: {"source": s, "available": True, "applicable": True, "is_flagged": True, "score": 90.0, "error": None, "reason": "mal", "details": {}}
    skip_res = {"available": True, "applicable": False, "is_flagged": False, "score": 0, "error": None, "reason": "skip", "details": {}}
    mock_splunk = AsyncMock(return_value=True)

    with patch.object(jobs, "SessionLocal", isolated_db), \
         patch.object(jobs, "query_virustotal", AsyncMock(return_value=mal_res("virustotal"))), \
         patch.object(jobs, "query_abuseipdb", AsyncMock(return_value=mal_res("abuseipdb"))), \
         patch.object(jobs, "query_urlhaus", AsyncMock(return_value=mal_res("urlhaus"))), \
         patch.object(jobs, "query_misp", AsyncMock(return_value=mal_res("misp"))), \
         patch.object(jobs, "query_hibp", AsyncMock(return_value=skip_res)), \
         patch.object(jobs, "push_to_splunk", mock_splunk):
        asyncio.run(jobs.scan_watchlist())
        # Second run with same verdict must produce 0 duplicate alerts
        asyncio.run(jobs.scan_watchlist())

    db = isolated_db()
    assert db.query(models.AlertRecord).filter(models.AlertRecord.org_id == org1_id).count() == 1
    assert db.query(models.AlertRecord).filter(models.AlertRecord.org_id == org2_id).count() == 1
    assert mock_splunk.await_count == 2
    db.close()

    # Tenant IOC cache isolation (B6)
    clean_res = lambda s: {"source": s, "available": True, "applicable": True, "is_flagged": False, "score": 0.0, "error": None, "reason": "clean", "details": {}}
    org1_priv = AsyncMock(return_value={
        "virustotal": clean_res("virustotal"),
        "abuseipdb": clean_res("abuseipdb"),
        "urlhaus": clean_res("urlhaus"),
        "misp": {"source": "misp", "available": True, "applicable": True, "is_flagged": True, "score": 85.0, "error": None, "reason": "priv", "details": {"events": ["PRIVATE_ORG1_EVENT"]}},
        "hibp": skip_res,
    })
    org2_clean = AsyncMock(return_value={
        "virustotal": clean_res("virustotal"),
        "abuseipdb": clean_res("abuseipdb"),
        "urlhaus": clean_res("urlhaus"),
        "misp": clean_res("misp"),
        "hibp": skip_res,
    })

    with patch.object(main_mod, "_run_all_connectors", org1_priv):
        r1 = client.post("/api/lookup", json={"ioc_value": "8.8.4.4", "ioc_type": "ip"}, headers=hdr1)
        assert r1.status_code == 200 and r1.json()["verdict"] == "malicious"

    with patch.object(main_mod, "_run_all_connectors", org2_clean):
        r2 = client.post("/api/lookup", json={"ioc_value": "8.8.4.4", "ioc_type": "ip"}, headers=hdr2)
        assert r2.status_code == 200 and r2.json()["cached"] is False
        assert r2.json()["verdict"] == "benign"
        assert "PRIVATE_ORG1_EVENT" not in str(r2.json())

    db = isolated_db()
    rows = db.query(models.IOCRecord).filter(models.IOCRecord.ioc_value == "8.8.4.4").all()
    assert len(rows) == 2 and {r.org_id for r in rows} == {org1_id, org2_id}
    db.close()


# --- A5 & A6: Strong-signal floor & "unknown" verdict handling ---
def test_a5_and_a6_scoring_floor_and_unknown_verdict(isolated_db):
    # Total feed failure -> "unknown" (0.0)
    score, verdict, evaluated, warnings = engine.evaluate_sources({
        "virustotal": {"available": True, "applicable": True, "is_flagged": False, "score": 0, "error": "Timeout"},
        "abuseipdb": {"available": True, "applicable": True, "is_flagged": False, "score": 0, "error": "429"},
    })
    assert verdict == "unknown" and score == 0.0 and evaluated == [] and len(warnings) == 2

    # Strong VT hit (90) + clean feeds -> strong-signal floor keeps it "malicious" (76.5)
    score2, verdict2, _, _ = engine.evaluate_sources({
        "virustotal": {"available": True, "applicable": True, "is_flagged": True, "score": 90.0, "error": None},
        "abuseipdb": {"available": True, "applicable": True, "is_flagged": False, "score": 0.0, "error": None},
        "urlhaus": {"available": True, "applicable": True, "is_flagged": False, "score": 0.0, "error": None},
    })
    assert score2 == 76.5 and verdict2 == "malicious"

    # Lookup returning "unknown" is NOT cached; watchlist "unknown" scan preserves last_verdict
    client = TestClient(main_mod.app)
    org, _, hdr = _create_org_and_admin(client, "Scoring Org", "score_admin")
    org_id = org["org_id"]
    err_res = {"available": True, "applicable": True, "is_flagged": False, "score": 0, "error": "Timeout", "details": {}}

    with patch.object(main_mod, "_run_all_connectors", AsyncMock(return_value={k: err_res for k in ["virustotal", "abuseipdb", "urlhaus", "misp", "hibp"]})):
        r = client.post("/api/lookup", json={"ioc_value": "4.4.4.4", "ioc_type": "ip"}, headers=hdr)
        assert r.status_code == 200 and r.json()["verdict"] == "unknown"

    db = isolated_db()
    assert db.query(models.IOCRecord).filter(models.IOCRecord.org_id == org_id, models.IOCRecord.ioc_value == "4.4.4.4").first() is None
    wl = models.WatchlistRecord(org_id=org_id, ioc_value="5.6.7.8", ioc_type="ip", last_verdict="malicious", last_score=88.0)
    db.add(wl)
    db.commit()
    wl_id = wl.id
    db.close()

    with patch.object(jobs, "SessionLocal", isolated_db), \
         patch.object(jobs, "query_virustotal", AsyncMock(return_value=err_res)), \
         patch.object(jobs, "query_abuseipdb", AsyncMock(return_value=err_res)), \
         patch.object(jobs, "query_urlhaus", AsyncMock(return_value=err_res)), \
         patch.object(jobs, "query_misp", AsyncMock(return_value=err_res)), \
         patch.object(jobs, "query_hibp", AsyncMock(return_value=err_res)):
        asyncio.run(jobs.scan_watchlist())

    db = isolated_db()
    wl_after = db.query(models.WatchlistRecord).filter(models.WatchlistRecord.id == wl_id).first()
    assert wl_after.last_verdict == "malicious" and wl_after.last_checked is not None
    assert db.query(models.AlertRecord).filter(models.AlertRecord.org_id == org_id).count() == 0
    db.close()


# --- A7: URLhaus & MISP hash checks ---
def test_a7_urlhaus_and_misp_hash_checks(monkeypatch):
    monkeypatch.setenv("URLHAUS_API_KEY", "test-urlhaus-key")
    monkeypatch.setenv("MISP_URL", "https://misp.example.org")
    monkeypatch.setenv("MISP_AUTH_KEY", "test-misp-key")

    md5_h, sha1_h, sha256_h = "a" * 32, "b" * 40, "c" * 64
    mock_post = AsyncMock()
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.raise_for_status = MagicMock()
    mock_resp.json.return_value = {"query_status": "no_results", "response": {"Attribute": []}}
    mock_post.return_value = mock_resp

    mock_client = AsyncMock()
    mock_client.post = mock_post
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = None

    with patch("connectors.httpx.AsyncClient", return_value=mock_client):
        r_sha1 = asyncio.run(connectors.query_urlhaus(sha1_h, "hash"))
        assert r_sha1["status"] == "not_applicable" and mock_post.await_count == 0

        asyncio.run(connectors.query_urlhaus(md5_h, "hash"))
        assert mock_post.await_args.kwargs["data"] == {"md5_hash": md5_h}

        asyncio.run(connectors.query_urlhaus(sha256_h, "file"))
        assert mock_post.await_args.kwargs["data"] == {"sha256_hash": sha256_h}

        for hval, expected_type in [(md5_h, "md5"), (sha1_h, "sha1"), (sha256_h, "sha256")]:
            asyncio.run(connectors.query_misp(hval, "hash"))
            assert mock_post.await_args.args[0] == "https://misp.example.org/attributes/restSearch"
            assert mock_post.await_args.kwargs["json"]["type"] == expected_type


# --- A8: STIX 2.1 IPv6, IPv4, and quoted SHA-256 ---
def test_a8_stix21_ipv6_ipv4_and_hashes(isolated_db):
    client = TestClient(main_mod.app)
    org, _, hdr = _create_org_and_admin(client, "STIX Org", "stix_admin")
    sha256_h = "c" * 64

    db = isolated_db()
    items = [
        models.WatchlistRecord(org_id=org["org_id"], ioc_value="2001:db8::1", ioc_type="ip"),
        models.WatchlistRecord(org_id=org["org_id"], ioc_value="1.2.3.4", ioc_type="ip"),
        models.WatchlistRecord(org_id=org["org_id"], ioc_value=sha256_h, ioc_type="hash"),
    ]
    db.add_all(items)
    db.commit()
    ids = [i.id for i in items]
    db.close()

    expected = [
        "[ipv6-addr:value = '2001:db8::1']",
        "[ipv4-addr:value = '1.2.3.4']",
        f"[file:hashes.'SHA-256' = '{sha256_h}']",
    ]
    for wid, exp in zip(ids, expected):
        r = client.get(f"/api/export/stix21/{wid}", headers=hdr)
        assert r.status_code == 200
        assert r.json()["objects"][0]["pattern"] == exp


# --- A9: Error isolation in scan_watchlist ---
def test_a9_watchlist_scan_error_isolation(isolated_db):
    client = TestClient(main_mod.app)
    org, _, _ = _create_org_and_admin(client, "Iso Org", "iso_admin")
    org_id = org["org_id"]

    db = isolated_db()
    w1 = models.WatchlistRecord(org_id=org_id, ioc_value="10.0.0.1", ioc_type="ip", last_verdict="benign")
    w2 = models.WatchlistRecord(org_id=org_id, ioc_value="10.0.0.2", ioc_type="ip", last_verdict="benign")
    db.add_all([w1, w2])
    db.commit()
    id1, id2 = w1.id, w2.id
    db.close()

    healthy_mal = {"source": "abuseipdb", "available": True, "applicable": True, "is_flagged": True, "score": 90.0, "error": None, "reason": "bad", "details": {}}
    skip_res = {"available": True, "applicable": False, "is_flagged": False, "score": 0, "error": None, "reason": "skip", "details": {}}

    real_eval = jobs.evaluate_sources
    calls = {"n": 0}

    def crash_first_row(src):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("row 1 unexpected failure")
        return real_eval(src)

    with patch.object(jobs, "SessionLocal", isolated_db), \
         patch.object(jobs, "evaluate_sources", side_effect=crash_first_row), \
         patch.object(jobs, "query_virustotal", AsyncMock(side_effect=RuntimeError("boom"))), \
         patch.object(jobs, "query_abuseipdb", AsyncMock(return_value=healthy_mal)), \
         patch.object(jobs, "query_urlhaus", AsyncMock(return_value=skip_res)), \
         patch.object(jobs, "query_misp", AsyncMock(return_value=skip_res)), \
         patch.object(jobs, "query_hibp", AsyncMock(return_value=skip_res)), \
         patch.object(jobs, "push_to_splunk", AsyncMock(return_value=True)):
        asyncio.run(jobs.scan_watchlist())

    db = isolated_db()
    r1 = db.query(models.WatchlistRecord).filter(models.WatchlistRecord.id == id1).first()
    r2 = db.query(models.WatchlistRecord).filter(models.WatchlistRecord.id == id2).first()
    assert r1.last_verdict == "benign" and r1.last_checked is None
    assert r2.last_verdict == "malicious" and r2.last_score == 90.0 and r2.last_checked is not None
    db.close()
