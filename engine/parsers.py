from datetime import datetime

def parse_log(line):
    line = line.strip()

    if "GET" in line and "401" in line:
        ip = line.split()[0]
        return {
            "type": "web",
            "ip": ip,
            "status": 401,
            "time": datetime.now()
        }

    if line.startswith("BLOCK"):
        parts = line.split()
        return {
            "type": "firewall",
            "ip": parts[1],
            "port": parts[-1],
            "time": datetime.now()
        }

    if "Failed password" in line:
        parts = line.split()
        return {
            "type": "auth",
            "user": parts[4],
            "ip": parts[-1],
            "time": datetime.now()
        }

    return None
