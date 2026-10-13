/**
 * 비동기 처리 신뢰성: 다중 워커 중복 처리 0건, 실패 시 재시도·실패 기록, 복구·정리 작업.
 */
import type { Job } from 'bullmq';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { Config } from '../src/config.js';
import type { Db } from '../src/db/pool.js';
import { AiVerifier } from '../src/pipeline/ai-verifier.js';
import { runMaintenance } from '../src/pipeline/maintenance.js';
import { aiInputKey, processScan } from '../src/pipeline/process-scan.js';
import { createScanQueue, type ScanJobData, type ScanQueue } from '../src/pipeline/queue.js';
import { createScanWorker, handleScanJob } from '../src/pipeline/scan-worker.js';
import { extractContext, extractSnippet } from '../src/scanner/snippet.js';
import {
  aiResponse,
  createTestDb,
  FakeAiClient,
  obliterateQueue,
  resetDb,
  TEST_PREFIX,
  testConfig,
} from './helpers.js';

const VULNERABLE = 'app.get("/u", (req, res) => db.query("SELECT * FROM users WHERE id = " + req.query.id));';

let config: Config;
let db: Db;
let queue: ScanQueue;
let userId: number;

async function createScan(content = VULNERABLE): Promise<number> {
  const { rows } = await db.query<{ id: number }>(
    "INSERT INTO scans (user_id, name, file_count) VALUES ($1, 'w', 1) RETURNING id",
    [userId],
  );
  const id = rows[0]?.id as number;
  await db.query("INSERT INTO scan_files (scan_id, path, language, content) VALUES ($1, 'a.js', 'javascript', $2)", [
    id,
    content,
  ]);
  return id;
}

const fakeJob = (scanId: number, attemptsMade: number) =>
  ({ data: { scanId }, attemptsMade, opts: { attempts: 4 } }) as unknown as Job<ScanJobData>;

const throwingVerifier = {
  verify: async () => {
    throw new Error('외부 API 장애');
  },
} as unknown as AiVerifier;

beforeAll(async () => {
  config = testConfig();
  db = await createTestDb(config);
  queue = createScanQueue(config.redisUrl, config.queueName, TEST_PREFIX);
});

beforeEach(async () => {
  await resetDb(db);
  const { rows } = await db.query<{ id: number }>(
    "INSERT INTO users (email, password_hash) VALUES ('w@example.com', 'x') RETURNING id",
  );
  userId = rows[0]?.id as number;
});

afterAll(async () => {
  await queue?.close();
  if (config) await obliterateQueue(config);
  await db?.end();
});

describe('다중 워커', () => {
  it('워커 2개가 동시에 돌아도 각 스캔은 정확히 한 번 처리된다', async () => {
    const processed: number[] = [];
    const logger = {
      info: (obj: object) => processed.push((obj as { scanId: number }).scanId),
      error: () => undefined,
    };
    const deps = { db, verifier: null, maxAiCalls: 0 };
    const workers = [1, 2].map(() =>
      createScanWorker({
        redisUrl: config.redisUrl,
        queueName: config.queueName,
        prefix: TEST_PREFIX,
        concurrency: 3,
        deps,
        logger,
      }),
    );
    try {
      const ids = await Promise.all(Array.from({ length: 8 }, () => createScan()));
      // 같은 스캔을 두 번 넣어도 jobId 로 한 번만 들어간다.
      for (const id of ids) {
        await queue.enqueue(id);
        await queue.enqueue(id);
      }
      const deadline = Date.now() + 20_000;
      while (Date.now() < deadline) {
        const { rows } = await db.query<{ n: number }>(
          "SELECT COUNT(*)::int AS n FROM scans WHERE status = 'COMPLETED'",
        );
        if (rows[0]?.n === ids.length) break;
        await new Promise((r) => setTimeout(r, 150));
      }
      expect(processed.sort((a, b) => a - b)).toEqual([...ids].sort((a, b) => a - b));
      const { rows } = await db.query<{ scan_id: number; n: number }>(
        'SELECT scan_id, COUNT(*)::int AS n FROM vulnerabilities GROUP BY scan_id',
      );
      expect(rows).toHaveLength(ids.length);
      for (const row of rows) expect(row.n).toBe(1);
    } finally {
      await Promise.all(workers.map((w) => w.close()));
    }
  });
});

describe('실패 처리', () => {
  it('재시도가 남아 있으면 QUEUED(재시도 대기)로, 마지막 시도면 FAILED 로 기록한다', async () => {
    const id = await createScan();
    const deps = { db, verifier: throwingVerifier, maxAiCalls: 5 };

    await expect(handleScanJob(fakeJob(id, 0), db, deps)).rejects.toThrow('외부 API 장애');
    let scan = (await db.query('SELECT status, error_message FROM scans WHERE id = $1', [id])).rows[0];
    expect(scan.status).toBe('QUEUED');
    expect(scan.error_message).toMatch(/^재시도 대기/);

    await expect(handleScanJob(fakeJob(id, 3), db, deps)).rejects.toThrow();
    scan = (await db.query('SELECT status, error_message, finished_at FROM scans WHERE id = $1', [id])).rows[0];
    expect(scan.status).toBe('FAILED');
    // 사용자에게는 내부 오류 메시지 대신 오류 종류만 노출
    expect(scan.error_message).toBe('분석 중 오류가 발생했습니다 (Error)');
    expect(scan.finished_at).toBeTruthy();
  });

  it('실패 후 재실행하면 부분 결과 없이 처음부터 다시 만든다 (멱등)', async () => {
    const id = await createScan();
    await expect(
      handleScanJob(fakeJob(id, 0), db, { db, verifier: throwingVerifier, maxAiCalls: 5 }),
    ).rejects.toThrow();
    expect(await processScan(id, { db, verifier: null, maxAiCalls: 0 })).toBe('COMPLETED');
    expect(await processScan(id, { db, verifier: null, maxAiCalls: 0 })).toBe('SKIPPED');
    const { rows } = await db.query<{ n: number }>(
      'SELECT COUNT(*)::int AS n FROM vulnerabilities WHERE scan_id = $1',
      [id],
    );
    expect(rows[0]?.n).toBe(1);
  });

  it('AI 키가 없으면 AST 결과만 저장한다 (UNVERIFIED)', async () => {
    const id = await createScan();
    await processScan(id, { db, verifier: null, maxAiCalls: 30 });
    const { rows } = await db.query('SELECT ai_verdict, suggestion_status FROM vulnerabilities WHERE scan_id = $1', [
      id,
    ]);
    expect(rows).toEqual([{ ai_verdict: 'UNVERIFIED', suggestion_status: 'NONE' }]);
  });
});

describe('AI 판정 묶기·재사용', () => {
  const SAFE = 'app.get("/u", (req, res) => db.query("SELECT * FROM users WHERE id = $1", [req.query.id]));';
  const countingVerifier = () => {
    const ai = new FakeAiClient(() => aiResponse({ verdict: 'CONFIRMED', severity: 'CRITICAL', suggestedCode: SAFE }));
    return { ai, verifier: new AiVerifier(ai) };
  };

  async function scanFor(owner: number, files: Array<[string, string]>): Promise<number> {
    const { rows } = await db.query<{ id: number }>(
      "INSERT INTO scans (user_id, name, file_count) VALUES ($1, 'c', $2) RETURNING id",
      [owner, files.length],
    );
    const id = rows[0]?.id as number;
    for (const [path, content] of files) {
      await db.query("INSERT INTO scan_files (scan_id, path, language, content) VALUES ($1, $2, 'javascript', $3)", [
        id,
        path,
        content,
      ]);
    }
    return id;
  }

  const verdicts = async (scanId: number) =>
    (
      await db.query(
        `SELECT v.ai_verdict, v.suggestion_status, v.suggested_code, s.version
           FROM vulnerabilities v LEFT JOIN suggestions s ON s.vulnerability_id = v.id
          WHERE v.scan_id = $1 ORDER BY v.id`,
        [scanId],
      )
    ).rows;

  it('같은 입력의 후보(사본 파일)는 AI 를 한 번만 부르고 모두 같은 판정·추천을 받는다', async () => {
    const id = await scanFor(userId, [
      ['a.js', VULNERABLE],
      ['copy/a.js', VULNERABLE],
    ]);
    const { ai, verifier } = countingVerifier();
    await processScan(id, { db, verifier, maxAiCalls: 30 });
    expect(ai.requests).toHaveLength(1);
    const expected = { ai_verdict: 'CONFIRMED', suggestion_status: 'VALID', suggested_code: SAFE, version: 1 };
    expect(await verdicts(id)).toEqual([expected, expected]);
  });

  it('같은 사용자가 같은 코드를 다시 올리면 이전 판정을 재사용하고, 다른 사용자에게는 재사용하지 않는다', async () => {
    const { ai, verifier } = countingVerifier();
    await processScan(await scanFor(userId, [['a.js', VULNERABLE]]), { db, verifier, maxAiCalls: 30 });
    expect(ai.requests).toHaveLength(1);

    const again = await scanFor(userId, [['renamed/b.js', VULNERABLE]]);
    await processScan(again, { db, verifier, maxAiCalls: 30 });
    expect(ai.requests).toHaveLength(1); // 호출 상한과 무관하게 재사용
    expect(await verdicts(again)).toEqual([
      { ai_verdict: 'CONFIRMED', suggestion_status: 'VALID', suggested_code: SAFE, version: 1 },
    ]);

    const { rows } = await db.query<{ id: number }>(
      "INSERT INTO users (email, password_hash) VALUES ('other@example.com', 'x') RETURNING id",
    );
    await processScan(await scanFor(rows[0]?.id as number, [['a.js', VULNERABLE]]), { db, verifier, maxAiCalls: 30 });
    expect(ai.requests).toHaveLength(2);
  });

  it('스캔 안의 다른 마이그레이션 파일에서 켠 RLS 를 반영한다', async () => {
    const { rows } = await db.query<{ id: number }>(
      "INSERT INTO scans (user_id, name, file_count) VALUES ($1, 'rls', 2) RETURNING id",
      [userId],
    );
    const id = rows[0]?.id as number;
    const files: Array<[string, string]> = [
      ['supabase/migrations/001_orders.sql', 'create table public.orders (id bigint primary key);'],
      ['supabase/migrations/002_rls.sql', 'alter table public.orders enable row level security;'],
      ['supabase/migrations/003_logs.sql', 'create table public.logs (id bigint primary key);'],
    ];
    for (const [path, content] of files) {
      await db.query("INSERT INTO scan_files (scan_id, path, language, content) VALUES ($1, $2, 'text', $3)", [
        id,
        path,
        content,
      ]);
    }
    await processScan(id, { db, verifier: null, maxAiCalls: 0 });
    const found = await db.query(
      `SELECT f.path, v.rule_code FROM vulnerabilities v JOIN scan_files f ON f.id = v.scan_file_id WHERE v.scan_id = $1`,
      [id],
    );
    expect(found.rows).toEqual([{ path: 'supabase/migrations/003_logs.sql', rule_code: 'VS-OPEN-ACCESS' }]);
  });

  it('키는 줄 번호에 무관하고, 문맥이 바뀌면 달라진다', () => {
    const fill = (n: number) => Array.from({ length: n }, (_, i) => `const filler${i % 3} = ${i % 3};`);
    const key = (lines: string[]) => {
      const content = lines.join('\n');
      const line = lines.indexOf(VULNERABLE) + 1;
      return aiInputKey({
        ruleCode: 'VS-SQLI',
        language: 'javascript',
        message: 'm',
        snippet: extractSnippet(content, line, line),
        context: extractContext(content, line, line),
      });
    };
    const base = key([...fill(30), VULNERABLE, ...fill(3)]);
    expect(key([...fill(45), VULNERABLE, ...fill(3)])).toBe(base); // 위에 줄이 늘어도 ±12줄 문맥이 같으면 같은 키
    expect(key([...fill(30), VULNERABLE, 'validate(req.query.id);', ...fill(2)])).not.toBe(base);
  });
});

describe('주기 작업', () => {
  it('큐에 못 들어간 오래된 QUEUED 스캔을 다시 넣고, 보관 기간이 지난 원문을 지운다', async () => {
    const stale = await createScan();
    await db.query("UPDATE scans SET queued_at = now() - interval '5 minutes' WHERE id = $1", [stale]);
    const old = await createScan();
    await db.query("UPDATE scans SET status = 'COMPLETED', finished_at = now() - interval '10 days' WHERE id = $1", [
      old,
    ]);

    const result = await runMaintenance(db, queue, 7);
    expect(result).toEqual({ requeued: 1, purged: 1 });
    const { rows } = await db.query('SELECT content FROM scan_files WHERE scan_id = $1', [old]);
    expect(rows[0].content).toBeNull();
  });
});
