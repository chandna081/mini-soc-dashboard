# engine/rules.py
from collections import defaultdict
import uuid
from datetime import datetime

web_401 = defaultdict(int)
port_activity = defaultdict(set)
auth_failures = defaultdict(int)

def apply_rules(event):
    alerts = []

    # Rule 1: Multiple 401 errors
    if event["type"] == "web":
        web_401[event["ip"]] += 1
        if web_401[event["ip"]] >= 3:
            alerts.append({
                "alert_id": str(uuid.uuid4()),
                "type": "Multiple 401 Errors",
                "severity": "MEDIUM",
                "ips": [event["ip"]],
                "users": [],
                "first_seen": datetime.now().isoformat(),
                "last_seen": datetime.now().isoformat(),
                "related_events": [],
                "notes": "Repeated HTTP 401 responses"
            })

    # Rule 2: Port scan
    if event["type"] == "firewall":
        port_activity[event["ip"]].add(event["port"])
        if len(port_activity[event["ip"]]) >= 3:
            alerts.append({
                "alert_id": str(uuid.uuid4()),
                "type": "Port Scan Detected",
                "severity": "HIGH",
                "ips": [event["ip"]],
                "users": [],
                "first_seen": datetime.now().isoformat(),
                "last_seen": datetime.now().isoformat(),
                "related_events": [],
                "notes": "Multiple ports accessed in short time"
            })

    # Rule 3: Failed login
    if event["type"] == "auth":
        auth_failures[event["user"]] += 1
        alerts.append({
            "alert_id": str(uuid.uuid4()),
            "type": "Failed Login Attempt",
            "severity": "LOW",
            "ips": [event["ip"]],
            "users": [event["user"]],
            "first_seen": datetime.now().isoformat(),
            "last_seen": datetime.now().isoformat(),
            "related_events": [],
            "notes": "Authentication failure detected"
        })

    return alerts
