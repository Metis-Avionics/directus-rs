// mitred-dashboard — read-path ramp load test (k6)
// OWED: k6 is not installed in the sandbox (checked 2026-12-30). Run on a
// host with k6 >= 0.49 against a locally booted dashboard.
//
// Boot (check the dashboard crate's current binary name first — the
// mitred worktree was mid-refactor on 2026-12-30):
//   cd ~/workspace/metis/mitred
//   cargo run -p mitred-dashboard --bin web --release   # bind per crate config
//
// Run:
//   BASE_URL=http://127.0.0.1:<dashboard-port> \
//     k6 run --out json=mitred-dashboard-result.json k6/mitred-dashboard.js
//
// Shape: read-only (dashboard/report reads are the served surface; the
// pipeline itself is batch, load-tested via cargo bench, not HTTP).
import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  stages: [
    { duration: '1m', target: 10 },
    { duration: '1m', target: 50 },
    { duration: '1m', target: 100 },
    { duration: '2m', target: 200 },
    { duration: '1m', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<500', 'p(99)<1500'],
  },
};

const BASE = __ENV.BASE_URL || 'http://127.0.0.1:3000';
const PATHS = (__ENV.PATHS || '/,/health,/api/reports').split(',');

export default function () {
  const path = PATHS[Math.floor(Math.random() * PATHS.length)];
  const res = http.get(`${BASE}${path}`);
  check(res, { 'status 200/401/403': (x) => [200, 401, 403].includes(x.status) });
  sleep(0.1);
}
