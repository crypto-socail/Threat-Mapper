import os
import sys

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


# --- B4: Approved Internal SIEM Hosts / CIDRs ---
def test_b4_siem_internal_allowlist_and_metadata_block(monkeypatch):
    internal_url = "https://10.20.1.5:8088/services/collector"
    metadata_url = "http://169.254.169.254/latest/meta-data"

    # Blocked by default
    monkeypatch.delenv("APPROVED_SIEM_HOSTS", raising=False)
    monkeypatch.delenv("APPROVED_SIEM_CIDRS", raising=False)
    with pytest.raises(ValueError, match="Blocked non-public IP"):
        auth.validate_outbound_siem_url(internal_url)
    with pytest.raises(ValueError, match="Blocked non-public IP"):
        auth.validate_outbound_siem_url(metadata_url)

    # Allowed via APPROVED_SIEM_CIDRS (invalid CIDR entries ignored without crashing)
    monkeypatch.setenv("APPROVED_SIEM_CIDRS", "not-a-cidr, 10.20.0.0/16")
    assert auth.validate_outbound_siem_url(internal_url) == internal_url

    # Allowed via APPROVED_SIEM_HOSTS
    monkeypatch.delenv("APPROVED_SIEM_CIDRS", raising=False)
    monkeypatch.setenv("APPROVED_SIEM_HOSTS", "10.20.1.5, splunk.internal")
    assert auth.validate_outbound_siem_url(internal_url) == internal_url
    assert auth.validate_outbound_siem_url("https://splunk.internal:8088/services/collector") == "https://splunk.internal:8088/services/collector"

    # Cloud metadata / link-local ALWAYS remains blocked even if passed in broad CIDR or hosts
    monkeypatch.setenv("APPROVED_SIEM_CIDRS", "0.0.0.0/0, 169.254.0.0/16")
    monkeypatch.setenv("APPROVED_SIEM_HOSTS", "169.254.169.254, metadata.google.internal")
    with pytest.raises(ValueError, match="Blocked non-public IP"):
        auth.validate_outbound_siem_url(metadata_url)
    with pytest.raises(ValueError, match="Cloud metadata"):
        auth.validate_outbound_siem_url("http://metadata.google.internal/computeMetadata/v1/")


# --- B5: Revocable Long-Term Feed API Keys for Wazuh ---
def test_b5_feed_api_keys_pull_isolation_and_revocation(isolated_db):
    client = TestClient(main_mod.app)
    org1, _, hdr1 = _create_org_and_admin(client, "Org One", "org1_admin")
    org2, _, hdr2 = _create_org_and_admin(client, "Org Two", "org2_admin")
    org1_id, org2_id = org1["org_id"], org2["org_id"]

    # Seed malicious IOCs in both orgs
    db = isolated_db()
    db.add_all([
        models.WatchlistRecord(org_id=org1_id, ioc_value="1.1.1.1", ioc_type="ip"),
        models.IOCRecord(org_id=org1_id, ioc_value="1.1.1.1", ioc_type="ip", verdict="malicious", confidence_score=95.0),
        models.WatchlistRecord(org_id=org2_id, ioc_value="2.2.2.2", ioc_type="ip"),
        models.IOCRecord(org_id=org2_id, ioc_value="2.2.2.2", ioc_type="ip", verdict="malicious", confidence_score=92.0),
    ])
    db.commit()
    db.close()

    # Org 1 admin creates a FeedApiKey
    create_resp = client.post(
        f"/api/organizations/{org1_id}/feed-keys",
        json={"name": "Wazuh Prod Manager"},
        headers=hdr1,
    )
    assert create_resp.status_code == 200, create_resp.text
    key_data = create_resp.json()
    raw_api_key = key_data["api_key"]
    key_id = key_data["id"]
    assert raw_api_key.startswith("tm_feed_")
    assert key_data["key_prefix"] == raw_api_key[:12]

    # DB stores only SHA-256 hash, never plaintext
    db = isolated_db()
    db_key = db.query(models.FeedApiKey).filter(models.FeedApiKey.id == key_id).first()
    assert db_key is not None and db_key.key_hash != raw_api_key
    assert db_key.key_hash == auth.hash_api_key(raw_api_key)
    assert db_key.last_used_at is None
    db.close()

    # Fetch GET /api/feed using ONLY X-API-Key (no JWT)
    feed_resp = client.get("/api/feed", headers={"X-API-Key": raw_api_key})
    assert feed_resp.status_code == 200, feed_resp.text
    feed_body = feed_resp.json()
    assert feed_body["org_id"] == org1_id
    assert [i["ioc_value"] for i in feed_body["feed"]] == ["1.1.1.1"]

    # Confirm last_used_at updated and list endpoint omits key_hash
    list_resp = client.get(f"/api/organizations/{org1_id}/feed-keys", headers=hdr1)
    assert list_resp.status_code == 200
    listed = list_resp.json()["feed_keys"][0]
    assert listed["last_used_at"] is not None
    assert "key_hash" not in listed and "api_key" not in listed

    # Existing Bearer JWT access to GET /api/feed remains backward-compatible
    jwt_feed = client.get("/api/feed", headers=hdr1)
    assert jwt_feed.status_code == 200
    assert [i["ioc_value"] for i in jwt_feed.json()["feed"]] == ["1.1.1.1"]

    # Unauthenticated GET /api/feed returns 401
    assert client.get("/api/feed").status_code == 401

    # Cross-org admin & non-admin analyst receive 403 on key management endpoints (and 404 for key_id in wrong org)
    assert client.post(f"/api/organizations/{org2_id}/feed-keys", json={"name": "Bad"}, headers=hdr1).status_code == 403
    assert client.get(f"/api/organizations/{org2_id}/feed-keys", headers=hdr1).status_code == 403
    assert client.delete(f"/api/organizations/{org1_id}/feed-keys/{key_id}", headers=hdr2).status_code == 403
    assert client.delete(f"/api/organizations/{org2_id}/feed-keys/{key_id}", headers=hdr2).status_code == 404

    # Create an analyst in Org 1 and verify 403 on key management
    inv = client.post(f"/api/organizations/{org1_id}/invites", json={"role": "analyst"}, headers=hdr1).json()
    analyst = client.post(
        "/api/auth/register",
        json={"username": "org1_analyst", "password": "StrongPassword123!", "org_id": org1_id, "invite_token": inv["invite_token"]},
    ).json()
    analyst_hdr = {"Authorization": f"Bearer {analyst['access_token']}"}
    assert client.post(f"/api/organizations/{org1_id}/feed-keys", json={"name": "Nope"}, headers=analyst_hdr).status_code == 403
    assert client.get(f"/api/organizations/{org1_id}/feed-keys", headers=analyst_hdr).status_code == 403
    assert client.delete(f"/api/organizations/{org1_id}/feed-keys/{key_id}", headers=analyst_hdr).status_code == 403

    # Revoke key -> X-API-Key immediately returns 401
    rev_resp = client.delete(f"/api/organizations/{org1_id}/feed-keys/{key_id}", headers=hdr1)
    assert rev_resp.status_code == 200 and rev_resp.json()["revoked"] is True
    assert client.get("/api/feed", headers={"X-API-Key": raw_api_key}).status_code == 401


# --- B2: 429 Retry, Exhaustion, and Non-Retryable Client Errors ---
def test_b2_rate_limit_retry_exhaustion_and_no_retry_on_401_403(monkeypatch):
    import asyncio
    from unittest.mock import AsyncMock, MagicMock, patch
    import connectors

    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-vt-key")
    monkeypatch.setenv("VT_RPM", "0")
    monkeypatch.setenv("OSINT_RETRY_BASE_SECONDS", "0")

    def _resp(status_code, payload=None, headers=None):
        import httpx
        return httpx.Response(
            status_code=status_code,
            json=payload or {},
            headers=headers or {},
            request=httpx.Request("GET", "https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4"),
        )

    # 1. 429 (Retry-After: 0) followed by 200 -> retries and succeeds
    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = None
    mock_client.get.side_effect = [
        _resp(429, headers={"Retry-After": "0"}),
        _resp(200, payload={"data": {"attributes": {"last_analysis_stats": {"malicious": 3, "harmless": 50}}}}),
    ]
    with patch("connectors.httpx.AsyncClient", return_value=mock_client):
        res_ok = asyncio.run(connectors.query_virustotal("1.2.3.4", "ip"))
    assert mock_client.get.await_count == 2
    assert res_ok["is_flagged"] is True and res_ok["error"] is None

    # 2. Repeated 429s -> exhausts 3 attempts and returns clean _errored dict
    mock_client.get.reset_mock()
    mock_client.get.side_effect = [
        _resp(429, headers={"Retry-After": "0"}),
        _resp(429, headers={"Retry-After": "0"}),
        _resp(429, headers={"Retry-After": "0"}),
    ]
    with patch("connectors.httpx.AsyncClient", return_value=mock_client):
        res_429 = asyncio.run(connectors.query_virustotal("1.2.3.4", "ip"))
    assert mock_client.get.await_count == 3
    assert res_429["status"] == "error" and "429" in res_429["error"]

    # 3. 401 / 403 fails immediately with only 1 attempt
    for code in (401, 403):
        mock_client.get.reset_mock()
        mock_client.get.side_effect = [_resp(code)]
        with patch("connectors.httpx.AsyncClient", return_value=mock_client):
            res_auth = asyncio.run(connectors.query_virustotal("1.2.3.4", "ip"))
        assert mock_client.get.await_count == 1
        assert res_auth["status"] == "error" and res_auth["is_flagged"] is False


# --- B2: Per-Provider Async Rate Limiter ---
def test_b2_per_provider_limiter_concurrent_pacing(monkeypatch):
    import asyncio
    import time
    import connectors

    # 1200 RPM -> 0.05s minimum spacing between requests
    monkeypatch.setenv("TEST_PROVIDER_RPM", "1200")
    limiter = connectors.ProviderRateLimiter("test_provider", "TEST_PROVIDER_RPM", 1200.0)

    async def _run_three():
        timestamps = []

        async def _hit():
            await limiter.acquire()
            timestamps.append(time.monotonic())

        await asyncio.gather(_hit(), _hit(), _hit())
        return sorted(timestamps)

    ts = asyncio.run(_run_three())
    assert len(ts) == 3
    assert (ts[-1] - ts[0]) >= 0.08, f"Expected serialized spacing >= 0.08s, got {ts[-1] - ts[0]}"


# --- B3: Embedded Scheduler Toggle in FastAPI Lifespan ---
def test_b3_embedded_scheduler_toggle(monkeypatch):
    from unittest.mock import patch

    monkeypatch.setenv("ENABLE_EMBEDDED_SCHEDULER", "false")
    with patch.object(main_mod, "start_scheduler") as mock_start, \
         patch.object(main_mod, "stop_scheduler") as mock_stop:
        with TestClient(main_mod.app):
            pass
    assert mock_start.call_count == 0
    assert mock_stop.call_count == 0

    monkeypatch.setenv("ENABLE_EMBEDDED_SCHEDULER", "true")
    with patch.object(main_mod, "start_scheduler") as mock_start, \
         patch.object(main_mod, "stop_scheduler") as mock_stop:
        with TestClient(main_mod.app):
            pass
    assert mock_start.call_count == 1
    assert mock_stop.call_count == 1


# --- B3: Standalone Worker --once ---
def test_b3_standalone_worker_run_once(isolated_db):
    import asyncio
    from unittest.mock import patch
    import jobs
    import worker

    with patch.object(worker, "engine", isolated_db.kw["bind"]), \
         patch.object(jobs, "SessionLocal", isolated_db):
        asyncio.run(worker.run_once())


# --- B3: Splunk HEC Retries ---
def test_b3_splunk_hec_retries_and_permanent_403(monkeypatch):
    import asyncio
    from unittest.mock import AsyncMock, MagicMock, patch
    import siem

    monkeypatch.setenv("SPLUNK_RETRY_BASE_SECONDS", "0")
    url = "https://splunk.example.com:8088/services/collector"

    def _resp(status_code):
        r = MagicMock()
        r.status_code = status_code
        return r

    # 1. Transient 503 -> retries and succeeds on attempt 2
    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = None
    mock_client.post.side_effect = [_resp(503), _resp(200)]

    with patch("siem.httpx.AsyncClient", return_value=mock_client):
        ok = asyncio.run(siem.push_to_splunk(url, "tok", {"ioc_value": "1.2.3.4"}, base_backoff=0.0))
    assert ok is True
    assert mock_client.post.await_count == 2

    # 2. Permanent 403 -> fails immediately with 1 attempt
    mock_client.post.reset_mock()
    mock_client.post.side_effect = [_resp(403)]
    with patch("siem.httpx.AsyncClient", return_value=mock_client):
        fail_403 = asyncio.run(siem.push_to_splunk(url, "bad-tok", {"ioc_value": "1.2.3.4"}, base_backoff=0.0))
    assert fail_403 is False
    assert mock_client.post.await_count == 1


# --- B7: Chunked File Upload Streaming, Empty Rejection & 32 MB Cap ---
def test_b7_file_upload_chunked_streaming_limits(isolated_db, monkeypatch):
    import hashlib
    from unittest.mock import AsyncMock, patch

    client = TestClient(main_mod.app)
    _, _, hdr = _create_org_and_admin(client, "Upload Org", "upload_admin")

    # 1. Valid upload computes SHA-256 via chunked streaming and returns enrichment
    payload = b"MZ" + b"A" * 512
    expected_sha256 = hashlib.sha256(payload).hexdigest()
    clean_res = lambda s: {"source": s, "available": True, "applicable": True, "is_flagged": False, "score": 0.0, "error": None, "reason": "clean", "details": {}}
    skip_res = {"available": True, "applicable": False, "is_flagged": False, "score": 0, "error": None, "reason": "skip", "details": {}}

    with patch.object(
        main_mod,
        "_run_all_connectors",
        AsyncMock(return_value={
            "virustotal": clean_res("virustotal"),
            "abuseipdb": skip_res,
            "urlhaus": clean_res("urlhaus"),
            "misp": skip_res,
            "hibp": skip_res,
        }),
    ):
        r_ok = client.post(
            "/api/lookup/file",
            headers=hdr,
            files={"file": ("sample.exe", payload, "application/octet-stream")},
        )
    assert r_ok.status_code == 200, r_ok.text
    body = r_ok.json()
    assert body["ioc"] == expected_sha256
    assert body["file_inspection"]["sha256"] == expected_sha256
    assert body["verdict"] == "benign"

    # 2. Empty 0-byte upload -> 400
    r_empty = client.post(
        "/api/lookup/file",
        headers=hdr,
        files={"file": ("empty.bin", b"", "application/octet-stream")},
    )
    assert r_empty.status_code == 400

    # 3. Oversized upload (> MAX_UPLOAD_BYTES) -> 413 early
    monkeypatch.setattr(main_mod, "MAX_UPLOAD_BYTES", 1024)
    r_big = client.post(
        "/api/lookup/file",
        headers=hdr,
        files={"file": ("too_big.bin", b"X" * 2048, "application/octet-stream")},
    )
    assert r_big.status_code == 413
    assert "32 MB" in r_big.json()["detail"]
