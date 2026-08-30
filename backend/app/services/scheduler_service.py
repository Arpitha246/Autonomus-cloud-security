from apscheduler.schedulers.background import BackgroundScheduler

from app.aws.scanner import run_aws_scan
from app.database.database import SessionLocal
from app.services.audit_service import create_audit_log
from app.services.scan_service import save_scan_snapshot


scheduler = BackgroundScheduler()

DEFAULT_REGION = "ap-south-1"


def scheduled_aws_scan():
    db = SessionLocal()

    try:
        result = run_aws_scan(DEFAULT_REGION)

        save_scan_snapshot(
            db=db,
            user_id=None,
            region=DEFAULT_REGION,
            results=result,
        )

        create_audit_log(
            db=db,
            user_id=None,
            action="AWS_SCAN",
            status="SUCCESS",
            details="Scheduled AWS security scan completed",
        )
    except Exception as e:
        create_audit_log(
            db=db,
            user_id=None,
            action="AWS_SCAN",
            status="FAILED",
            details=str(e),
        )
        print(f"Scheduled AWS scan failed: {e}")
    finally:
        db.close()


def start_scheduler():
    if not scheduler.running:
        scheduler.add_job(
            scheduled_aws_scan,
            "interval",
            minutes=5,
            id="realtime_aws_scan",
            replace_existing=True,
        )
        scheduler.start()


def stop_scheduler():
    if scheduler.running:
        scheduler.shutdown()
