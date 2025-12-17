# engine/correlator.py
from dateutil import parser as dateparse
import datetime
import uuid

def share_key(a, b):
    # a,b are alert dicts. share if same ip or user
    if set(a.get("ips", [])) & set(b.get("ips", [])):
        return True
    if set(a.get("users", [])) & set(b.get("users", [])):
        return True
    return False

def correlate(alerts, window_minutes=10):
    """
    Group alerts that share keys within a time window.
    Returns list of groups.
    """
    alerts_sorted = sorted(alerts, key=lambda x: x["first_seen"])
    groups = []
    for a in alerts_sorted:
        a_first = dateparse.parse(a["first_seen"])
        a_last = dateparse.parse(a["last_seen"])
        placed = False
        for g in groups:
            g_last = dateparse.parse(g["last_seen"])
            # time proximity
            if (a_first - g_last).total_seconds() <= window_minutes * 60 and share_key(a, g):
                # merge
                g["alert_ids"].append(a["alert_id"])
                g["ips"] = list(set(g["ips"] + a.get("ips", [])))
                g["users"] = list(set(g["users"] + a.get("users", [])))
                g["first_seen"] = min(g["first_seen"], a["first_seen"])
                g["last_seen"] = max(g["last_seen"], a["last_seen"])
                g["types"] = list(set(g["types"] + [a["type"]]))
                placed = True
                break
        if not placed:
            groups.append({
                "group_id": str(uuid.uuid4()),
                "alert_ids": [a["alert_id"]],
                "ips": list(a.get("ips", [])),
                "users": list(a.get("users", [])),
                "first_seen": a["first_seen"],
                "last_seen": a["last_seen"],
                "types": [a["type"]],
            })
    return groups
