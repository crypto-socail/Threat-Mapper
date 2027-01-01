import asyncio
import os
from datetime import datetime, timezone
import httpx
from auth import validate_outbound_siem_url

_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})


async def push_to_splunk(
    endpoint_url: str,
    auth_token: str,
    ioc_data: dict,
    max_attempts: int = 3,
    base_backoff: float | None = None,
) -> bool:
    """Validates outbound target against SSRF and pushes a threat alert to Splunk HEC with retries."""
    try:
        safe_url = validate_outbound_siem_url(endpoint_url)
    except ValueError as e:
        print(f"        -> [SECURITY] Blocked unsafe SIEM URL: {e}", flush=True)
        return False

    headers = {
        "Authorization": f"Splunk {auth_token}",
        "Content-Type": "application/json",
    }
    payload = {
        "time": datetime.now(timezone.utc).timestamp(),
        "sourcetype": "threatmapper:alert",
        "event": ioc_data,
    }
    backoff_base = (
        float(os.getenv("SPLUNK_RETRY_BASE_SECONDS", "0.5"))
        if base_backoff is None
        else base_backoff
    )

    for attempt in range(max_attempts):
        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                response = await client.post(safe_url, json=payload, headers=headers)

            if 200 <= response.status_code < 300:
                if attempt > 0:
                    print(f"        -> [SIEM] Splunk push succeeded on attempt {attempt + 1}/{max_attempts}", flush=True)
                return True

            if response.status_code in _RETRYABLE_STATUS_CODES or response.status_code >= 500:
                print(
                    f"        -> [WARNING] Splunk HEC returned HTTP {response.status_code} "
                    f"(attempt {attempt + 1}/{max_attempts})",
                    flush=True,
                )
                if attempt < max_attempts - 1:
                    delay = min(10.0, backoff_base * (2**attempt))
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue
                print(f"        -> [ERROR] Splunk push exhausted {max_attempts} attempts (HTTP {response.status_code})", flush=True)
                return False

            print(
                f"        -> [ERROR] Splunk HEC rejected payload with permanent HTTP {response.status_code}; not retrying.",
                flush=True,
            )
            return False

        except (httpx.TimeoutException, httpx.ConnectError) as exc:
            print(
                f"        -> [WARNING] Splunk HEC connection/timeout error: {exc} "
                f"(attempt {attempt + 1}/{max_attempts})",
                flush=True,
            )
            if attempt < max_attempts - 1:
                delay = min(10.0, backoff_base * (2**attempt))
                if delay > 0:
                    await asyncio.sleep(delay)
                continue
            print(f"        -> [ERROR] Splunk push exhausted {max_attempts} attempts: {exc}", flush=True)
            return False

        except Exception as exc:
            print(f"        -> [ERROR] Splunk Push Failed: {exc}", flush=True)
            return False

    return False
