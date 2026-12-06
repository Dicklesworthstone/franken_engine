// Section-14 Capability-Isolated Extension Workload Benchmark
// Deterministic policy-mediation extension: normalizes incoming extension
// requests, filters capabilities against an attenuation allowlist, strips
// secret headers, and emits a canonical JSON verdict summary.

class CapabilityPolicyFilter {
  constructor(allowedCaps, forbiddenHeaders) {
    this.allowed = new Set(allowedCaps);
    this.forbidden = new Set(forbiddenHeaders);
  }

  evaluate(request) {
    const { extId, requestedCaps = [], headers = {} } = request;
    const granted = [];
    const denied = [];
    for (const cap of requestedCaps) {
      if (this.allowed.has(cap)) {
        granted.push(cap);
      } else {
        denied.push(cap);
      }
    }
    const sanitizedHeaders = {};
    let redactedCount = 0;
    for (const key of Object.keys(headers).sort()) {
      if (this.forbidden.has(key.toLowerCase())) {
        redactedCount += 1;
      } else {
        sanitizedHeaders[key] = headers[key];
      }
    }
    return {
      extId,
      allow: denied.length === 0,
      grantedCount: granted.length,
      deniedCount: denied.length,
      redactedCount,
      headerKeys: Object.keys(sanitizedHeaders).length,
    };
  }
}

const filter = new CapabilityPolicyFilter(
  ["vm_dispatch", "heap_allocate", "builtin", "console", "fs_read"],
  ["authorization", "cookie", "x-api-secret"],
);

const capSets = [
  ["vm_dispatch", "heap_allocate", "console"],
  ["vm_dispatch", "fs_read", "net_egress"],
  ["vm_dispatch", "builtin", "fs_read"],
  ["vm_dispatch", "process_spawn"],
];

let allowedTotal = 0;
let deniedTotal = 0;
let redactedTotal = 0;
let headerTotal = 0;

for (let i = 0; i < 250; i++) {
  const req = JSON.parse(
    JSON.stringify({
      extId: `ext-${i % 16}`,
      requestedCaps: capSets[i % capSets.length],
      headers: {
        "x-trace-id": `t-${i}`,
        "content-type": "application/json",
        Authorization: "Bearer top-secret",
        "X-Api-Secret": "classified",
      },
    }),
  );
  const verdict = filter.evaluate(req);
  if (verdict.allow) {
    allowedTotal += 1;
  } else {
    deniedTotal += 1;
  }
  redactedTotal += verdict.redactedCount;
  headerTotal += verdict.headerKeys;
}

console.log(
  JSON.stringify({
    allowedTotal,
    deniedTotal,
    redactedTotal,
    headerTotal,
  }),
);
