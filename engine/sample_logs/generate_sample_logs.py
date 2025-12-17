# sample_logs/generate_sample_logs.py
import random, datetime

def gen_apache_line(ip, ts, status, url="/login"):
    # e.g. 1.2.3.4 - - [11/Dec/2025:08:12:34 +0000] "GET /login HTTP/1.1" 401 154 "-" "UA"
    tstr = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f"{ip} - - [{tstr}] \"GET {url} HTTP/1.1\" {status} 154 \"-\" \"UA\""

def gen_sshd_line(ip, ts, user, failed=True, port=50000):
    month = ts.strftime("%b")
    day = ts.day
    time = ts.strftime("%H:%M:%S")
    if failed:
        return f"{month} {day} {time} host sshd[1234]: Failed password for invalid user {user} from {ip} port {port} ssh2"
    else:
        return f"{month} {day} {time} host sshd[1234]: Accepted password for {user} from {ip} port {port} ssh2"

def gen_firewall_line(ts, src, dst, sport, dport, action="BLOCK"):
    return f"{ts.isoformat()},{src},{dst},{sport},{dport},{action},policy"

def generate_sample(n=200):
    lines = []
    base = datetime.datetime.utcnow()
    for i in range(n):
        t = base + datetime.timedelta(seconds=i*3)
        r = random.random()
        if r < 0.5:
            # apache
            ip = f"192.168.1.{random.randint(2,250)}"
            status = 401 if random.random() < 0.05 else 200
            lines.append(gen_apache_line(ip,t,status))
        elif r < 0.8:
            # ssh
            ip = f"10.0.0.{random.randint(2,250)}"
            user = random.choice(["alice","bob","root","admin","service"])
            failed = random.random() < 0.1
            lines.append(gen_sshd_line(ip,t,user,failed=failed, port=random.randint(40000,60000)))
        else:
            # firewall
            src = f"203.0.113.{random.randint(2,250)}"
            dst = f"10.0.0.{random.randint(2,250)}"
            dport = random.randint(20,1024)
            action = "BLOCK" if random.random() < 0.1 else "ALLOW"
            lines.append(gen_firewall_line(t,src,dst, random.randint(1000,65000), dport, action=action))
    # inject a port-scan ip
    scan_ip = "198.51.100.45"
    ts = base + datetime.timedelta(seconds=5)
    for p in range(20,50):
        lines.append(gen_firewall_line(ts, scan_ip, "10.0.0.5", 40000+p, p, "BLOCK"))
    # inject multiple 401 attack
    attacker = "203.0.113.9"
    for i in range(7):
        ts2 = base + datetime.timedelta(seconds=10+i)
        lines.append(gen_apache_line(attacker, ts2, 401))
    # inject repeated failed ssh for a user
    badip = "198.51.100.15"
    for i in range(8):
        ts3 = base + datetime.timedelta(seconds=200+i*10)
        lines.append(gen_sshd_line(badip, ts3, "root", failed=True, port=50000+i))
    return lines

if __name__ == "__main__":
    for l in generate_sample(200):
        print(l)
