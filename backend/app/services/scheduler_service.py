from apscheduler.schedulers.background import BackgroundScheduler

from app.aws.scanner import run_aws_scan


scheduler = BackgroundScheduler()


def scheduled_aws_scan():
    try:
        run_aws_scan("ap-south-1")
    except Exception as e:
        print(f"Scheduled AWS scan failed: {e}")


def start_scheduler():
    if not scheduler.running:
        scheduler.add_job(
            scheduled_aws_scan,
            "interval",
            hours=24,
            id="daily_aws_scan",
            replace_existing=True,
        )
        scheduler.start()


def stop_scheduler():
    if scheduler.running:
        scheduler.shutdown()