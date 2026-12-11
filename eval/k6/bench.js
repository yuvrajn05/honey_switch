// k6 benchmark for HoneySwitch, normal (clean) traffic only.
//
//   TARGET  base URL: the proxy (http://localhost:8080) or the real backend
//           directly (http://localhost:3001), to see what the proxy adds
//   MODE    "latency":    fixed 50 requests/s for 30 s, latency without queueing
//           "throughput": 50 virtual users sending back-to-back for 30 s
//
// Example: docker run --rm --network host -v "$PWD/eval/k6:/k6" \
//            -e TARGET=http://localhost:8080 -e MODE=latency grafana/k6 run /k6/bench.js
import http from 'k6/http';
import { check } from 'k6';

const TARGET = __ENV.TARGET || 'http://localhost:8080';
const MODE = __ENV.MODE || 'latency';

const scenarios = {
  latency: { executor: 'constant-arrival-rate', rate: 50, timeUnit: '1s', duration: '30s', preAllocatedVUs: 50 },
  throughput: { executor: 'constant-vus', vus: 50, duration: '30s' },
};

export const options = {
  scenarios: { [MODE]: scenarios[MODE] },
  summaryTrendStats: ['avg', 'p(50)', 'p(95)', 'p(99)', 'max'],
};

// a few normal requests, the kind the proxy must pass to the real backend
const PATHS = ['/api/users', '/api/users/1', '/api/users?q=alice', '/api/users?sort=name&page=2'];

export default function () {
  const res = http.get(TARGET + PATHS[Math.floor(Math.random() * PATHS.length)]);
  // a JSON list or object from the real backend, not the honeypot's {"status": ...}
  check(res, { 'served by real backend': (r) => r.status === 200 && !r.body.includes('"status":"success"') });
}
