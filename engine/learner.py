# engine/learner.py
import math, time, json
from collections import defaultdict

# frequency counts stored in disk file for persistence (simple)
STORE_FILE = "freq_store.json"

class Learner:
    def __init__(self, load_from_disk=True, decay_hours=24.0):
        self.decay = decay_hours
        self.counts = defaultdict(float)
        self.last_ts = time.time()
        if load_from_disk:
            try:
                with open(STORE_FILE, "r") as f:
                    data = json.load(f)
                    self.counts.update(data.get("counts", {}))
                    self.last_ts = data.get("last_ts", self.last_ts)
            except Exception:
                pass

    def decay_counts(self):
        now = time.time()
        dt = (now - self.last_ts) / 3600.0
        if dt <= 0:
            return
        factor = math.exp(- dt / max(1.0, self.decay))
        for k in list(self.counts.keys()):
            self.counts[k] *= factor
            if self.counts[k] < 0.001:
                del self.counts[k]
        self.last_ts = now

    def bump(self, alert_type, count=1.0):
        self.decay_counts()
        self.counts[alert_type] = self.counts.get(alert_type, 0.0) + count
        self.persist()

    def score(self, alert_type, base=1.0):
        self.decay_counts()
        freq = self.counts.get(alert_type, 0.0)
        return base + math.log1p(freq)

    def persist(self):
        try:
            with open(STORE_FILE, "w") as f:
                json.dump({"counts": dict(self.counts), "last_ts": self.last_ts}, f)
        except Exception:
            pass
