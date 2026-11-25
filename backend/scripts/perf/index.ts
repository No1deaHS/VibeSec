/**
 * 성능 측정: npm run perf
 *
 * 테스트 DB(이름이 _test 로 끝나는 DB)를 비우고 고정 데이터(사용자 1·프로젝트 5·스캔 200·취약점 20,000)를 넣은 뒤
 *   1) 조회 API 의 p50·p95 — 실제 HTTP(127.0.0.1)로 한 번에 하나씩, 예열 20회 뒤 200회
 *   2) 업로드 스캔 처리 시간(대기→완료) — 파일 10·100·300개, AI·의존성 점검 끔, 크기마다 3회의 중앙값
 * 을 Markdown 표로 출력한다 (진행 상황은 stderr). 데이터·요청 순서·횟수가 고정이라 다시 돌리면 같은 표가 나온다.
 * 측정 데이터는 테스트 DB 에 남겨 EXPLAIN ANALYZE 로 볼 수 있다 (npm test 가 시작할 때 지운다).
 *
 * 준비: docker compose up -d (PostgreSQL·Redis), .env 의 TEST_DATABASE_URL·REDIS_URL
 */
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import { performance } from 'node:perf_hooks';
import { setTimeout as sleep } from 'node:timers/promises';
import { buildApp } from '../../src/app.js';
import { createPool } from '../../src/db/pool.js';
import { createScanQueue } from '../../src/pipeline/queue.js';
import { createScanWorker } from '../../src/pipeline/scan-worker.js';
import { createTestDb, obliterateQueue, resetDb, TEST_PREFIX, testConfig } from '../../test/helpers.js';
import { seedPerfData } from './seed.js';
import { buildUploadFiles } from './upload-files.js';

const WARMUP = 20;
const ITERATIONS = 200;
const P95_LIMIT_MS = 500;
const UPLOAD_SIZES = [10, 100, 300];
const UPLOAD_ROUNDS = 3;
const SCAN_TIMEOUT_MS = 180_000;

const progress = (message: string) => process.stderr.write(`… ${message}\n`);
const percentile = (sorted: number[], p: number) => sorted[Math.max(0, Math.ceil((p / 100) * sorted.length) - 1)] ?? 0;
const median = (values: number[]) =>
  percentile(
    [...values].sort((a, b) => a - b),
    50,
  );
const ms = (value: number) => `${value.toFixed(1)} ms`;
const msInt = (value: number) => `${Math.round(value).toLocaleString('en-US')} ms`;
const kb = (bytes: number) => `${(bytes / 1024).toFixed(1)} KB`;

const started = performance.now();
const config = testConfig({
  rateLimitMax: 1_000_000,
  anthropicApiKey: undefined,
  dependencyCheck: false,
  github: null,
});
const db = await createTestDb(config); // 이름이 _test 로 끝나는 DB 가 아니면 여기서 멈춘다
const queue = createScanQueue(config.redisUrl, config.queueName, TEST_PREFIX);
const app = await buildApp({ config, db, queue });

try {
  await resetDb(db);
  await app.listen({ host: '127.0.0.1', port: 0 });
  const base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}/api/v1`;

  // ── 사용자·데이터 ──
  const signup = await fetch(`${base}/auth/signup`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'perf@example.com', password: 'perf-password-2026' }),
  });
  if (signup.status !== 201) throw new Error(`가입 실패: ${signup.status}`);
  const account = (await signup.json()) as { data: { accessToken: string; user: { id: number } } };
  const headers = { authorization: `Bearer ${account.data.accessToken}` };
  progress('테스트 데이터 만드는 중 (사용자 1·프로젝트 5·스캔 200·취약점 20,000)');
  const seedStart = performance.now();
  const seed = await seedPerfData(db, account.data.user.id);
  const seedMs = performance.now() - seedStart;

  const version = await db.query<{ server_version: string }>('SHOW server_version');
  const cpu = os.cpus();

  // ── 1) 조회 API ──
  const big = seed.largestScan;
  const project = seed.projectIds[0] as number;
  const vulnPath = `/scans/${big.id}/vulnerabilities`;
  const cases = [
    { api: 'GET /scans', condition: '1쪽 (20개)', path: '/scans' },
    { api: 'GET /scans', condition: '프로젝트·상태 필터', path: `/scans?projectId=${project}&status=COMPLETED` },
    { api: 'GET /scans', condition: '마지막 쪽 (page=10)', path: '/scans?page=10' },
    { api: 'GET /scans/{id}/vulnerabilities', condition: '필터 없음', path: vulnPath },
    {
      api: 'GET /scans/{id}/vulnerabilities',
      condition: 'severity=CRITICAL,HIGH',
      path: `${vulnPath}?severity=CRITICAL,HIGH`,
    },
    { api: 'GET /scans/{id}/vulnerabilities', condition: 'owasp=A03', path: `${vulnPath}?owasp=A03` },
    { api: 'GET /scans/{id}/vulnerabilities', condition: 'path=src/routes/', path: `${vulnPath}?path=src/routes/` },
    {
      api: 'GET /scans/{id}/vulnerabilities',
      condition: 'includeRejected·size=100·마지막 쪽',
      path: `${vulnPath}?includeRejected=true&size=100&page=${Math.max(1, Math.ceil(big.vulnerabilities / 100))}`,
    },
    { api: 'GET /projects/{id}', condition: '스캔 40개 프로젝트', path: `/projects/${project}` },
    { api: 'GET /metrics', condition: '취약점 20,000건 집계', path: '/metrics' },
  ];

  const request = async (path: string) => {
    const start = performance.now();
    const res = await fetch(`${base}${path}`, { headers });
    const body = await res.text();
    const elapsed = performance.now() - start;
    if (res.status !== 200) throw new Error(`${path} → ${res.status}: ${body.slice(0, 200)}`);
    return { elapsed, body };
  };

  // /metrics 는 프로세스마다 첫 호출에서 벤치마크(276건)를 계산해 둔다. 그 한 번의 시간을 따로 적는다.
  const metricsCold = await request('/metrics');

  const apiRows: string[] = [];
  const over: string[] = [];
  for (const c of cases) {
    progress(`${c.api} ${c.condition}`);
    for (let i = 0; i < WARMUP; i++) await request(c.path);
    const samples: number[] = [];
    let last = '';
    for (let i = 0; i < ITERATIONS; i++) {
      const { elapsed, body } = await request(c.path);
      samples.push(elapsed);
      last = body;
    }
    samples.sort((a, b) => a - b);
    const p50 = percentile(samples, 50);
    const p95 = percentile(samples, 95);
    const parsed = JSON.parse(last) as { data: unknown; meta?: { total: number } };
    const rows = Array.isArray(parsed.data)
      ? `${parsed.data.length} / ${parsed.meta?.total ?? parsed.data.length}`
      : '-';
    const passed = p95 <= P95_LIMIT_MS;
    if (!passed) over.push(`${c.api} (${c.condition})`);
    apiRows.push(
      `| ${c.api} | ${c.condition} | ${rows} | ${kb(Buffer.byteLength(last))} | ${ms(p50)} | ${ms(p95)} | ${passed ? '✅' : '❌ 개선 대상'} |`,
    );
  }

  // ── 2) 업로드 스캔 처리 시간 ──
  // 워커는 운영처럼 따로 연결 풀을 쓰고, AI 검증·의존성 점검(외부 통신) 없이 돈다.
  const workerDb = createPool(config.databaseUrl);
  const worker = createScanWorker({
    redisUrl: config.redisUrl,
    queueName: config.queueName,
    prefix: TEST_PREFIX,
    concurrency: config.workerConcurrency,
    deps: { db: workerDb, verifier: null, maxAiCalls: config.aiMaxCallsPerScan, dependencyChecker: null },
  });
  const uploadRows: string[] = [];
  try {
    await worker.worker.waitUntilReady();
    for (const count of UPLOAD_SIZES) {
      const files = buildUploadFiles(count);
      const size = files.reduce((sum, f) => sum + Buffer.byteLength(f.content), 0);
      const runs: Array<{ upload: number; wait: number; done: number; total: number; found: number }> = [];
      for (let round = 1; round <= UPLOAD_ROUNDS; round++) {
        progress(`업로드 ${count}개 파일 (${round}/${UPLOAD_ROUNDS})`);
        const body = JSON.stringify({
          name: `perf-upload-${count}-${round}`,
          projectName: 'perf-upload',
          aiAnalysis: false,
          dependencyCheck: false,
          files,
        });
        const t0 = performance.now();
        const res = await fetch(`${base}/scans`, {
          method: 'POST',
          headers: { ...headers, 'content-type': 'application/json' },
          body,
        });
        const accepted = (await res.json()) as { data: { id: number } };
        const t1 = performance.now();
        if (res.status !== 202) throw new Error(`업로드 실패: ${res.status}`);
        const scanId = accepted.data.id;
        // 완료 감지: 10ms 간격으로 상태를 본다 (오차 10ms 이내)
        for (;;) {
          const { rows } = await db.query<{ status: string }>('SELECT status FROM scans WHERE id = $1', [scanId]);
          const status = rows[0]?.status;
          if (status === 'COMPLETED') break;
          if (status === 'FAILED') throw new Error(`스캔 ${scanId} 실패`);
          if (performance.now() - t1 > SCAN_TIMEOUT_MS) throw new Error(`스캔 ${scanId} 시간 초과`);
          await sleep(10);
        }
        const t2 = performance.now();
        const { rows } = await db.query<{ found: number; wait_ms: number }>(
          `SELECT (SELECT COUNT(*) FROM vulnerabilities v WHERE v.scan_id = s.id)::int AS found,
                  (EXTRACT(EPOCH FROM (s.started_at - s.queued_at)) * 1000)::float8 AS wait_ms
             FROM scans s WHERE s.id = $1`,
          [scanId],
        );
        runs.push({
          upload: t1 - t0,
          wait: rows[0]?.wait_ms ?? 0,
          done: t2 - t1,
          total: t2 - t0,
          found: rows[0]?.found ?? 0,
        });
      }
      const done = median(runs.map((r) => r.done));
      uploadRows.push(
        `| ${count} | ${kb(size)} | ${runs[0]?.found ?? 0} | ${msInt(median(runs.map((r) => r.upload)))} | ${msInt(median(runs.map((r) => r.wait)))} | ${msInt(done)} | ${ms(done / count)} | ${msInt(median(runs.map((r) => r.total)))} |`,
      );
    }
  } finally {
    await worker.close();
    await workerDb.end();
  }

  // ── 결과 ──
  const out = [
    '## VibeSec 성능 측정 (npm run perf)',
    '',
    `- 환경: Node ${process.version} · PostgreSQL ${version.rows[0]?.server_version} · ${cpu[0]?.model.trim()} × ${cpu.length} · 메모리 ${Math.round(os.totalmem() / 1024 ** 3)}GB · ${os.platform()}`,
    `- 데이터 (고정 시드): 사용자 1 · 프로젝트 ${seed.projectIds.length} · 스캔 ${seed.scans.total} (완료 ${seed.scans.completed}·실패 ${seed.scans.failed}) · 파일 ${seed.files.toLocaleString('en-US')} · 취약점 ${seed.vulnerabilities.toLocaleString('en-US')} — 만드는 데 ${msInt(seedMs)}`,
    `- 취약점 목록은 취약점이 가장 많은 스캔(${big.vulnerabilities}건)으로 잰다`,
    '',
    `### 조회 API (HTTP 순차 요청, 예열 ${WARMUP}회 뒤 ${ITERATIONS}회)`,
    '',
    '| API | 조건 | 응답 행 / 전체 | 응답 크기 | p50 | p95 | p95 ≤ 500ms |',
    '|---|---|---|---|---|---|---|',
    ...apiRows,
    '',
    `- /metrics 첫 호출(프로세스당 한 번, 벤치마크 계산 포함): ${msInt(metricsCold.elapsed)}`,
    over.length ? `- p95 500ms 초과: ${over.join(', ')}` : '- 모든 조회 API 의 p95 가 500ms 이내',
    '',
    `### 업로드 스캔 처리 시간 (AI·의존성 점검 끔, 워커 동시 처리 ${config.workerConcurrency}, ${UPLOAD_ROUNDS}회 중앙값)`,
    '',
    '| 파일 수 | 업로드 크기 | 탐지 수 | 업로드 응답 (POST→202) | 대기 (QUEUED→RUNNING) | 대기→완료 | 파일당 | 합계 |',
    '|---|---|---|---|---|---|---|---|',
    ...uploadRows,
    '',
    `측정 시간 ${msInt(performance.now() - started)}`,
  ];
  console.log(out.join('\n'));
} finally {
  await app.close();
  await queue.close();
  await obliterateQueue(config);
  await db.end();
}
