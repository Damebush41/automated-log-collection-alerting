from collections import Counter
from datetime import datetime, time, timedelta

# Configuration
WORK_START = time(8, 0)   # 08:00
WORK_END = time(18, 0)    # 18:00
REPORT_FILE = "alerts_report.txt"


def generate_mock_events():
    """
    Generates a fake list of 'failed logon' events so the detection
    and reporting logic can be demonstrated on ANY OS (macOS, Windows, Linux).

    Each event is a dict:
        - timestamp (datetime)
        - username (str)
        - event_id (str)
    """
    now = datetime.now()

    events = []

    # User: alice – normal daytime failures
    for i in range(2):
        events.append({
            "timestamp": now.replace(hour=10, minute=15) + timedelta(minutes=i),
            "username": "alice",
            "event_id": "4625",  # failed logon
        })

    # User: bob – lots of failures (brute force style)
    for i in range(6):
        events.append({
            "timestamp": now.replace(hour=11, minute=30) + timedelta(minutes=i),
            "username": "bob",
            "event_id": "4625",
        })

    # User: serviceacct – failures at night (off-hours)
    for i in range(3):
        events.append({
            "timestamp": now.replace(hour=2, minute=45) + timedelta(minutes=i),
            "username": "serviceacct",
            "event_id": "4625",
        })

    # One event with missing timestamp (to show robustness)
    events.append({
        "timestamp": None,
        "username": "UNKNOWNUSER",
        "event_id": "4625",
    })

    return events


def is_off_hours(ts: datetime) -> bool:
    """
    True if timestamp is outside configured WORK_START–WORK_END.
    """
    if ts is None:
        return False
    local_t = ts.time()
    return not (WORK_START <= local_t <= WORK_END)


def filter_suspicious_events(events):
    """
    Detection logic (same idea as the Windows version):
    - Any failed logon outside business hours is suspicious
    - Any username with more than 3 failed logons is suspicious
    """
    suspicious = []

    # Count failures per user
    user_counts = Counter(ev["username"] for ev in events)

    for ev in events:
        reasons = []

        if is_off_hours(ev["timestamp"]):
            reasons.append("Off-hours failed logon")

        if user_counts[ev["username"]] > 3:
            reasons.append(
                f"Multiple failed logons for user ({user_counts[ev['username']]})"
            )

        if reasons:
            suspicious.append({**ev, "reasons": reasons})

    return suspicious, user_counts


def write_report(suspicious_events, user_counts):
    """
    Writes a simple text report summarizing suspicious activity.
    """
    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        f.write("Automated Log Collection & Alerting Report (Demo Mode)\n")
        f.write("=====================================================\n\n")
        f.write(f"Total failed logons analyzed: {sum(user_counts.values())}\n")
        f.write("Failed logons per user:\n")
        for user, count in user_counts.items():
            f.write(f"  - {user}: {count}\n")
        f.write("\n")

        f.write(f"Suspicious events found: {len(suspicious_events)}\n\n")

        for ev in suspicious_events:
            ts_str = (
                ev["timestamp"].isoformat()
                if isinstance(ev["timestamp"], datetime)
                else "UNKNOWN_TIME"
            )
            f.write("---- Suspicious Event ----\n")
            f.write(f"Time: {ts_str}\n")
            f.write(f"User: {ev['username']}\n")
            f.write(f"Event ID: {ev['event_id']}\n")
            f.write("Reasons:\n")
            for r in ev["reasons"]:
                f.write(f"  - {r}\n")
            f.write("\n")

    print(f"[+] Report written to {REPORT_FILE}")


def main():
    print("[*] Generating mock failed logon events (demo mode)...")
    events = generate_mock_events()
    print(f"[*] Generated {len(events)} events")

    print("[*] Applying detection logic...")
    suspicious, counts = filter_suspicious_events(events)

    print(f"[*] Suspicious events detected: {len(suspicious)}")
    write_report(suspicious, counts)


if __name__ == "__main__":
    main()
