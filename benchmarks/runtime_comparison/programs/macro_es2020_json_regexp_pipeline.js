// Real ES2020 Macro-Benchmark: JSON + RegExp Structured Event Pipeline
// Exercises `JSON.stringify`/`JSON.parse`, `RegExp` capture groups, template
// literals, and ES2020 `class` aggregation over deterministic telemetry rows.

class TelemetryAggregator {
  constructor() {
    this.counts = new Map();
    this.latencySum = 0;
    this.errors = 0;
  }

  ingest(line) {
    const m = /^\[([A-Z]+)\]\s+svc=([a-z0-9_-]+)\s+code=(\d{3})\s+ms=(\d+)$/.exec(line);
    if (!m) {
      return false;
    }
    const [, level, svc, codeStr, msStr] = m;
    const code = Number(codeStr);
    const ms = Number(msStr);
    this.latencySum += ms;
    if (level === "ERROR" || code >= 500) {
      this.errors += 1;
    }
    this.counts.set(svc, (this.counts.get(svc) || 0) + 1);
    return true;
  }

  report() {
    const entries = [...this.counts.entries()]
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(([svc, count]) => ({ svc, count }));
    return JSON.stringify({
      entries,
      latencySum: this.latencySum,
      errors: this.errors,
    });
  }
}

const services = ["auth-edge", "policy-vm", "replay-log", "witness-db"];
const levels = ["INFO", "INFO", "WARN", "ERROR"];
const agg = new TelemetryAggregator();
let matched = 0;

for (let i = 0; i < 300; i++) {
  const svc = services[i % services.length];
  const level = levels[i % levels.length];
  const code = level === "ERROR" ? 503 : level === "WARN" ? 429 : 200;
  const ms = (i * 13) % 97 + 1;
  const payload = JSON.stringify({
    line: `[${level}] svc=${svc} code=${code} ms=${ms}`,
  });
  const parsed = JSON.parse(payload);
  if (agg.ingest(parsed.line)) {
    matched += 1;
  }
}

console.log(`${matched}|${agg.report()}`);
