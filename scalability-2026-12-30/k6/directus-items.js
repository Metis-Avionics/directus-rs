// directus-rs — item read/write ramp-to-breaking load test (k6)
// OWED: k6 is not installed in the sandbox (checked 2026-12-30: `which k6`
// empty, no k6 in /usr/local/bin). Run on a host with k6 >= 0.49.
//
// Boot the server first (SQLite fixture posture, loopback only):
//   cd ~/workspace/metis/finish/directus-rs
//   cargo xtask scan-target --secs 3600        # boots directus_api on 127.0.0.1:8057, fixture-seeded sqlite
//   # or: cargo run --release -p directus_api  (env per docs/PARITY_HARNESS.md)
//
// Run:
//   BASE_URL=http://127.0.0.1:8057 TOKEN=<fixture admin token> \
//     k6 run --out json=directus-items-result.json k6/directus-items.js
//
// Shape: ramping VUs 0 -> 200 over 6 min, hold 2 min, ramp down.
// 90% reads (GET /items/:collection, GET /items/:collection/:id),
// 10% writes (POST create with unique id, PATCH, DELETE cleanup).
// Breaking point = first stage where error rate > 1% or p95 > 500 ms sustained.
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate, Trend } from 'k6/metrics';

const errors = new Rate('errors');
const writeLatency = new Trend('write_latency_ms', true);

export const options = {
  stages: [
    { duration: '1m', target: 10 },
    { duration: '1m', target: 50 },
    { duration: '1m', target: 100 },
    { duration: '2m', target: 200 }, // expected breaking region on a small VM
    { duration: '2m', target: 200 },
    { duration: '1m', target: 0 },
  ],
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<500', 'p(99)<1000'],
    errors: ['rate<0.01'],
  },
};

const BASE = __ENV.BASE_URL || 'http://127.0.0.1:8057';
const TOKEN = __ENV.TOKEN || '';
const COLLECTION = __ENV.COLLECTION || 'blog_posts';

function headers() {
  return TOKEN
    ? { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' }
    : { 'Content-Type': 'application/json' };
}

export default function () {
  const r = Math.random();
  if (r < 0.55) {
    const res = http.get(`${BASE}/items/${COLLECTION}?limit=25`, { headers: headers() });
    check(res, { 'list 200': (x) => x.status === 200 }) || errors.add(1);
  } else if (r < 0.9) {
    const id = 1 + Math.floor(Math.random() * 20);
    const res = http.get(`${BASE}/items/${COLLECTION}/${id}`, { headers: headers() });
    check(res, { 'get 200/404': (x) => x.status === 200 || x.status === 404 }) || errors.add(1);
  } else {
    const id = `load-${__VU}-${__ITER}-${Date.now()}`;
    const t0 = Date.now();
    const res = http.post(
      `${BASE}/items/${COLLECTION}`,
      JSON.stringify({ id, title: 'k6 load row', status: 'draft' }),
      { headers: headers() },
    );
    writeLatency.add(Date.now() - t0);
    const ok = check(res, { 'create 200/201': (x) => x.status === 200 || x.status === 201 });
    if (ok) {
      http.del(`${BASE}/items/${COLLECTION}/${id}`, null, { headers: headers() });
    } else {
      errors.add(1);
    }
  }
  sleep(0.1);
}
