from sqlalchemy.orm import Session

from database import SecurityLog


def evaluate_event(
    db: Session,
    username: str,
    event_type: str,
    ip_address: str,
    device: str,
) -> tuple[int, bool, str]:
    """Возвращает (risk_score, is_suspicious, reason)."""
    risk_score = 0
    reasons: list[str] = []

    recent_logs = (
        db.query(SecurityLog)
        .filter(SecurityLog.username == username)
        .order_by(SecurityLog.id.desc())
        .limit(10)
        .all()
    )

    if event_type == "login_failed":
        risk_score += 25
        reasons.append("failed login attempt")

        failed_streak = 0
        for log in recent_logs:
            if log.event_type == "login_failed":
                failed_streak += 1
            else:
                break

        if failed_streak >= 2:
            risk_score += 35
            reasons.append(f"{failed_streak + 1} failed logins in a row")

    elif event_type == "forbidden_access":
        risk_score += 55
        reasons.append("access attempt without required role")

    known_ips = {log.ip_address for log in recent_logs}
    if recent_logs and ip_address not in known_ips:
        risk_score += 20
        reasons.append("new IP address")

    known_devices = {log.device for log in recent_logs if log.device != "unknown"}
    if device != "unknown" and known_devices and device not in known_devices:
        risk_score += 15
        reasons.append("new device")

    risk_score = min(risk_score, 100)
    is_suspicious = risk_score >= 40
    reason = "; ".join(reasons) if reasons else "normal activity"

    return risk_score, is_suspicious, reason