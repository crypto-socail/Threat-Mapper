from __future__ import annotations

import hashlib
import ipaddress
import math
import re
from typing import Any
from urllib.parse import urlparse
from typing import Literal

AllowedIOCType = Literal["ip", "domain", "url", "hash", "email"]

SOURCE_WEIGHTS: dict[str, float] = {
    "virustotal": 0.30,
    "abuseipdb": 0.25,
    "urlhaus": 0.20,
    "misp": 0.15,
    "hibp": 0.10,
}

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+\.?$"
)
HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

def validate_and_normalize_ioc(ioc_value: str, ioc_type: str) -> str:
    val = (ioc_value or "").strip()
    if ioc_type in ("domain", "email"):
        val = val.lower()
    is_valid, err_msg = validate_ioc(val, ioc_type)
    if not is_valid:
        raise ValueError(err_msg or f"Invalid {ioc_type} IOC")
    return val

def validate_ioc(ioc_value: str, ioc_type: str) -> tuple[bool, str | None]:
    val = (ioc_value or "").strip()
    if not val:
        return False, "IOC value cannot be empty"

    if ioc_type == "ip":
        try:
            ipaddress.ip_address(val)
            return True, None
        except ValueError:
            return False, "Invalid IPv4 or IPv6 address"

    if ioc_type == "domain":
        if DOMAIN_RE.match(val):
            return True, None
        return False, "Invalid domain format"

    if ioc_type == "url":
        parsed = urlparse(val)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            return True, None
        return False, "Invalid URL; must start with http:// or https://"

    if ioc_type == "hash":
        if HASH_RE.match(val):
            return True, None
        return False, "Invalid hash; expected MD5 (32), SHA-1 (40), or SHA-256 (64) hex characters"

    if ioc_type == "email":
        if EMAIL_RE.match(val):
            return True, None
        return False, "Invalid email address format"

    return False, f"Unsupported IOC type: {ioc_type}"


def evaluate_sources(source_results: dict[str, dict[str, Any]]) -> tuple[float, str, list[str], list[str]]:
    applicable_weight_sum = 0.0
    weighted_risk_sum = 0.0
    max_flagged_score = 0.0
    any_flagged = False
    evaluated_sources: list[str] = []
    warnings: list[str] = []

    for source_name, weight in SOURCE_WEIGHTS.items():
        res = source_results.get(source_name)
        if not isinstance(res, dict) or not res:
            continue

        err = res.get("error")
        if err:
            warnings.append(f"{source_name}: {err}")
            continue

        if res.get("applicable") is False or res.get("available") is False:
            continue

        evaluated_sources.append(source_name)
        applicable_weight_sum += weight

        is_flagged = bool(res.get("is_flagged") or res.get("flagged"))
        raw_score = res.get("score")
        if is_flagged:
            any_flagged = True
            source_risk = float(raw_score) if isinstance(raw_score, (int, float)) and raw_score > 0 else 80.0
            source_risk = max(0.0, min(100.0, source_risk))
            if source_risk > max_flagged_score:
                max_flagged_score = source_risk
        else:
            source_risk = 0.0

        weighted_risk_sum += weight * source_risk

    # A6: Never return "benign" when zero applicable feeds succeeded
    if applicable_weight_sum <= 0.0 or not evaluated_sources:
        return 0.0, "unknown", evaluated_sources, warnings

    weighted_avg = weighted_risk_sum / applicable_weight_sum

    # A5: Strong-signal floor prevents clean/no-listing feeds from hiding a strong warning
    if any_flagged:
        final_score = max(weighted_avg, round(max_flagged_score * 0.85, 2))
    else:
        final_score = weighted_avg

    confidence_score = round(max(0.0, min(100.0, final_score)), 2)

    if confidence_score >= 65.0:
        verdict = "malicious"
    elif confidence_score >= 25.0:
        verdict = "suspicious"
    else:
        verdict = "benign"

    return confidence_score, verdict, evaluated_sources, warnings


def calculate_shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    entropy = 0.0
    for count in freq:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 2)


def detect_magic_type(data: bytes, filename: str | None = None) -> str:
    if data.startswith(b"MZ"):
        return "Windows PE / Executable (MZ)"
    if data.startswith(b"\x7fELF"):
        return "Linux / Unix ELF Binary"
    if data.startswith(b"%PDF"):
        return "PDF Document"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP / Office OpenXML / APK Archive"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG Image"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG Image"
    if filename and "." in filename:
        ext = filename.rsplit(".", 1)[-1].lower()
        return f"File (.{ext})"
    return "Binary / Unknown Format"


def inspect_file_bytes(content: bytes, filename: str | None = None) -> dict[str, Any]:
    entropy = calculate_shannon_entropy(content)
    return {
        "filename": filename or "uploaded_file",
        "size_bytes": len(content),
        "md5": hashlib.md5(content).hexdigest(),
        "sha1": hashlib.sha1(content).hexdigest(),
        "sha256": hashlib.sha256(content).hexdigest(),
        "magic_type": detect_magic_type(content, filename),
        "shannon_entropy": entropy,
        "likely_packed_or_encrypted": entropy >= 7.2,
    }


def build_context_and_summary(
    ioc_value: str,
    ioc_type: str,
    verdict: str,
    confidence_score: float,
    source_results: dict[str, dict[str, Any]],
    file_inspection: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str]:
    vt = ((source_results.get("virustotal") or {}).get("details") or {})
    abuse = ((source_results.get("abuseipdb") or {}).get("details") or {})
    urlhaus = ((source_results.get("urlhaus") or {}).get("details") or {})
    misp = ((source_results.get("misp") or {}).get("details") or {})
    hibp = ((source_results.get("hibp") or {}).get("details") or {})

    country = vt.get("country") or abuse.get("country")
    asn = vt.get("asn")
    as_owner = vt.get("as_owner") or abuse.get("isp")
    usage_type = abuse.get("usage_type")
    network = vt.get("network")
    total_reports = abuse.get("total_reports")
    is_tor = abuse.get("is_tor")

    tls_info = {
        "issuer": vt.get("tls_issuer"),
        "subject": vt.get("tls_subject"),
        "version": vt.get("tls_version"),
        "cipher": vt.get("tls_cipher"),
        "valid_from": vt.get("tls_valid_from"),
        "valid_to": vt.get("tls_valid_to"),
    }
    has_tls = any(v is not None for v in tls_info.values())

    tags: list[str] = []
    for tag_list in (vt.get("tags"), urlhaus.get("tags")):
        if isinstance(tag_list, list):
            for t in tag_list:
                if t and t not in tags:
                    tags.append(str(t))

    file_meta = dict(file_inspection or {})
    for key in ("file_type", "file_size", "meaningful_name", "signed", "signer", "threat_label", "md5", "sha1", "sha256"):
        if vt.get(key) is not None and key not in file_meta:
            file_meta[key] = vt.get(key)

    context: dict[str, Any] = {
        "location": {
            "country": country,
            "is_tor": bool(is_tor) if is_tor is not None else None,
        },
        "network": {
            "asn": asn,
            "as_owner": as_owner,
            "network": network,
            "usage_type": usage_type,
            "abuse_reports": total_reports,
        },
        "encryption": tls_info if has_tls else None,
        "file_info": file_meta or None,
        "threat_intel": {
            "vt_detection_ratio": vt.get("detection_ratio"),
            "urlhaus_threat": urlhaus.get("threat"),
            "urlhaus_status": urlhaus.get("url_status"),
            "misp_matched_attributes": misp.get("matched_attributes"),
            "hibp_breach_count": hibp.get("breach_count"),
            "hibp_breaches": hibp.get("breaches"),
            "tags": tags[:8],
        },
    }

    parts: list[str] = []

    if ioc_type == "ip":
        loc_bits = [p for p in [country, f"AS{asn}" if asn else None, as_owner] if p]
        loc_str = f" ({', '.join(loc_bits)})" if loc_bits else ""
        tor_str = " operating as a Tor node" if is_tor else ""
        rep_str = f" with {total_reports} abuse reports" if isinstance(total_reports, int) and total_reports > 0 else ""
        parts.append(f"IP address {ioc_value}{loc_str}{tor_str}{rep_str}.")
    elif ioc_type in ("domain", "url"):
        host_str = f" (HTTP {vt['last_http_status']})" if vt.get("last_http_status") else ""
        threat_str = f", associated with '{urlhaus['threat']}'" if urlhaus.get("threat") else ""
        parts.append(f"{ioc_type.upper()} indicator {ioc_value}{host_str}{threat_str}.")
    elif ioc_type in ("hash", "file"):
        f_type = (file_meta.get("file_type") or file_meta.get("magic_type") or "file")
        label = file_meta.get("threat_label") or urlhaus.get("threat")
        sig_str = "signed" if file_meta.get("signed") else "unsigned/unverified"
        label_str = f", classified as {label}" if label else ""
        parts.append(f"{f_type} ({sig_str}){label_str} for {ioc_value}.")
    elif ioc_type == "email":
        b_count = hibp.get("breach_count")
        if isinstance(b_count, int):
            parts.append(f"Email {ioc_value} appears in {b_count} known data breach(es).")
        else:
            parts.append(f"Email indicator {ioc_value}.")

    if has_tls:
        enc_bits = [p for p in [tls_info.get("version"), tls_info.get("cipher"), f"issuer: {tls_info['issuer']}" if tls_info.get("issuer") else None] if p]
        if enc_bits:
            parts.append(f"Observed TLS/certificate details: {', '.join(enc_bits)}.")

    if file_meta.get("likely_packed_or_encrypted") and isinstance(file_meta.get("shannon_entropy"), (int, float)):
        parts.append(f"High entropy ({file_meta['shannon_entropy']}/8.0) indicates possible packing or encryption.")

    if vt.get("detection_ratio"):
        parts.append(f"VirusTotal engine detections: {vt['detection_ratio']}.")

    if tags:
        parts.append(f"Tags: {', '.join(tags[:5])}.")

    parts.append(f"Overall assessment: {verdict.upper()} ({confidence_score}% confidence).")

    return context, " ".join(parts)