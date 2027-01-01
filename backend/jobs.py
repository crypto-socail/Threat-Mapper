import asyncio
import json
from datetime import datetime, timedelta, timezone
from apscheduler.schedulers.asyncio import AsyncIOScheduler
import models
from auth import decrypt_secret
from connectors import (
    query_abuseipdb,
    query_hibp,
    query_misp,
    query_urlhaus,
    query_virustotal,
)
from database import SessionLocal
from engine import build_context_and_summary, evaluate_sources
from siem import push_to_splunk

scheduler = AsyncIOScheduler()
SEVERITY_RANK = {"unknown": -1, "not currently known as bad": 0, "benign": 0, "suspicious": 1, "malicious": 2}


async def scan_watchlist():
    now = datetime.now(timezone.utc)
    print(f"\n[{now.isoformat()}] INTERVAL JOB: Scanning database watchlist...", flush=True)

    db = SessionLocal()
    try:
        watchlist = db.query(models.WatchlistRecord).all()
        records_to_scan = [
            {
                "id": r.id,
                "ioc_value": r.ioc_value,
                "ioc_type": r.ioc_type,
                "org_id": r.org_id,
                "alert_on_change": r.alert_on_change,
            }
            for r in watchlist
        ]
    except Exception as e:
        print(f" -> [ERROR] DB ERROR: {e}", flush=True)
        return
    finally:
        db.close()

    if not records_to_scan:
        return

    source_names = ["virustotal", "abuseipdb", "urlhaus", "misp", "hibp"]

    for record in records_to_scan:
        update_db = None
        try:
            results = await asyncio.gather(
                query_virustotal(record["ioc_value"], record["ioc_type"]),
                query_abuseipdb(record["ioc_value"], record["ioc_type"]),
                query_urlhaus(record["ioc_value"], record["ioc_type"]),
                query_misp(record["ioc_value"], record["ioc_type"]),
                query_hibp(record["ioc_value"], record["ioc_type"]),
                return_exceptions=True,
            )
            live_source_results = {}
            for name, item in zip(source_names, results):
                if isinstance(item, BaseException):
                    live_source_results[name] = {
                        "source": name,
                        "status": "error",
                        "available": True,
                        "applicable": True,
                        "is_flagged": False,
                        "score": 0,
                        "error": str(item),
                        "reason": str(item),
                        "details": {},
                    }
                else:
                    live_source_results[name] = item

            score, verdict, _, _ = evaluate_sources(live_source_results)
            context, abstract_summary = build_context_and_summary(
                ioc_value=record["ioc_value"],
                ioc_type=record["ioc_type"],
                verdict=verdict,
                confidence_score=score,
                source_results=live_source_results,
            )
            packed_breakdown = json.dumps({
                "sources": live_source_results,
                "context": context,
                "abstract_summary": abstract_summary,
            })

            update_db = SessionLocal()
            db_record = (
                update_db.query(models.WatchlistRecord)
                .filter(models.WatchlistRecord.id == record["id"])
                .first()
            )
            if not db_record:
                continue

            # Always record that a scan was attempted
            scan_time = datetime.now(timezone.utc)
            db_record.last_checked = scan_time

            # A6 guard: Do not overwrite known verdicts or fire alerts on transient feed outages ("unknown")
            if verdict == "unknown":
                update_db.commit()
                continue

            # Track escalation strictly per-organization using WatchlistRecord.last_verdict
            prev_verdict = db_record.last_verdict
            db_record.last_verdict = verdict
            db_record.last_score = score

            # Sync tenant-scoped IOC cache so /api/feed reflects live watchlist verdicts for this org only
            cached_ioc = (
                update_db.query(models.IOCRecord)
                .filter(
                    models.IOCRecord.org_id == db_record.org_id,
                    models.IOCRecord.ioc_value == db_record.ioc_value,
                )
                .first()
            )

            if cached_ioc:
                cached_ioc.verdict = verdict
                cached_ioc.confidence_score = score
                cached_ioc.source_breakdown = packed_breakdown
                cached_ioc.last_seen = scan_time
            else:
                update_db.add(
                    models.IOCRecord(
                        org_id=db_record.org_id,
                        ioc_value=db_record.ioc_value,
                        ioc_type=db_record.ioc_type,
                        verdict=verdict,
                        confidence_score=score,
                        source_breakdown=packed_breakdown,
                        last_seen=scan_time,
                    )
                )

            # Persist DB alert and fire SIEM push only on per-org verdict escalation
            escalated = SEVERITY_RANK.get(verdict, 0) > SEVERITY_RANK.get(prev_verdict, 0)
            if db_record.alert_on_change and escalated and verdict in ("suspicious", "malicious"):
                alert_msg = f"Watchlist IOC {db_record.ioc_value} escalated to {verdict.upper()} (score: {score})"
                update_db.add(
                    models.AlertRecord(
                        org_id=db_record.org_id,
                        ioc_value=db_record.ioc_value,
                        ioc_type=db_record.ioc_type,
                        threat_score=score,
                        message=alert_msg,
                    )
                )

                siem_config = (
                    update_db.query(models.SiemConfigRecord)
                    .filter(
                        models.SiemConfigRecord.org_id == db_record.org_id,
                        models.SiemConfigRecord.siem_type == "splunk",
                    )
                    .first()
                )
                if siem_config and siem_config.endpoint_url:
                    await push_to_splunk(
                        endpoint_url=siem_config.endpoint_url,
                        auth_token=decrypt_secret(siem_config.auth_token),
                        ioc_data={
                            "ioc_value": db_record.ioc_value,
                            "ioc_type": db_record.ioc_type,
                            "verdict": verdict,
                            "confidence_score": score,
                        },
                    )

            update_db.commit()
        except Exception as e:
            if update_db is not None:
                update_db.rollback()
            print(
                f"        -> [ERROR] Scan failed for watchlist_id={record.get('id')} "
                f"({record.get('ioc_value')}): {e}",
                flush=True,
            )
        finally:
            if update_db is not None:
                update_db.close()


def run_retention_cleanup():
    db = SessionLocal()
    try:
        cutoff_date = datetime.now(timezone.utc) - timedelta(days=90)
        deleted_iocs = db.query(models.IOCRecord).filter(models.IOCRecord.last_seen < cutoff_date).delete()
        deleted_alerts = db.query(models.AlertRecord).filter(models.AlertRecord.created_at < cutoff_date).delete()
        db.commit()
        print(f" -> [SUCCESS] Purged {deleted_iocs} old IOCs and {deleted_alerts} old alerts.", flush=True)
    except Exception as e:
        print(f" -> [ERROR] Cleanup Job Failed: {e}", flush=True)
        db.rollback()
    finally:
        db.close()


def start_scheduler():
    if not scheduler.running:
        scheduler.add_job(scan_watchlist, "interval", minutes=3, id="scan_watchlist", replace_existing=True)
        scheduler.add_job(run_retention_cleanup, "cron", hour=0, minute=0, id="retention_cleanup", replace_existing=True)
        scheduler.start()


def stop_scheduler():
    if scheduler.running:
        scheduler.shutdown(wait=False)