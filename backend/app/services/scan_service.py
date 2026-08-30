from sqlalchemy.orm import Session

from app.models.scan_snapshot import ScanSnapshot


SCAN_RESULT_KEYS = (
    "s3",
    "iam",
    "ec2",
    "security_groups",
)


def serialize_scan_results(results: dict) -> dict:
    serialized = {}

    for key in SCAN_RESULT_KEYS:
        findings = results.get(key, [])
        serialized[key] = [
            finding.model_dump()
            if hasattr(finding, "model_dump")
            else finding
            for finding in findings
        ]

    if results.get("scan_mode"):
        serialized["scan_mode"] = results["scan_mode"]

    if results.get("message"):
        serialized["message"] = results["message"]

    return serialized


def count_findings(results: dict) -> int:
    return sum(
        len(results.get(key, []))
        for key in SCAN_RESULT_KEYS
    )


def save_scan_snapshot(
    db: Session,
    user_id: int | None,
    region: str,
    results: dict,
) -> ScanSnapshot:
    serialized_results = serialize_scan_results(results)

    snapshot = ScanSnapshot(
        user_id=user_id,
        region=region,
        results=serialized_results,
        total_findings=count_findings(results),
    )

    db.add(snapshot)
    db.commit()
    db.refresh(snapshot)

    return snapshot


def get_latest_scan_snapshot(
    db: Session,
    user_id: int | None = None,
    is_admin: bool = False,
) -> ScanSnapshot | None:
    query = db.query(ScanSnapshot)

    if not is_admin and user_id is not None:
        query = query.filter(
            (ScanSnapshot.user_id == user_id)
            | (ScanSnapshot.user_id.is_(None))
        )

    return (
        query
        .order_by(ScanSnapshot.created_at.desc())
        .first()
    )
