from datetime import datetime, timezone

def collect():
    return [
        {
            "name": "runtime-local",
            "type": "SERVICE",
            "risk": "LOW",
            "status": "MONITORED",
            "checked": datetime.now(timezone.utc).isoformat(),
        }
    ]
