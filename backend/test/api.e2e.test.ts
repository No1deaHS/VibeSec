/**
 * 코드 업로드 → 보안 스캔(실제 BullMQ 워커) → 결과 조회 → 피드백 → 지표 까지 end-to-end 검증.
 * PostgreSQL(테스트 DB)·Redis 는 실제 인스턴스를 쓰고 AI 만 가짜 클라이언트로 바꾼다.
 */
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';
import { BENCHMARK_CASES } from '../src/benchmark/cases.js';
import type { Config } from '../src/config.js';
import type { Db } from '../src/db/pool.js';
import { AiVerifier } from '../src/pipeline/ai-verifier.js';
import { createScanQueue, type ScanQueue } from '../src/pipeline/queue.js';
import { createScanWorker, type ScanWorkerHandle } from '../src/pipeline/scan-worker.js';
import { RULES } from '../src/scanner/rules.js';
import {
  aiResponse,
  auth,
  createTestDb,
  FakeAiClient,
  obliterateQueue,
  resetDb,
  signup,
  TEST_PREFIX,
  type TestUser,
  testConfig,
  waitForScan,
} from './helpers.js';

const SECRET_VALUE = 'Tr0ub4dor&3x!';
const FILES = [
  {
    path: 'src/routes/users.js',
    content: [
      "const express = require('express');",
      'const app = express();',
      `const DB_PASSWORD = '${SECRET_VALUE}';`,
      "app.get('/users', async (req, res) => {",
      `  const rows = await db.query("SELECT * FROM users WHERE name = '" + req.query.name + "'");`,
      "  res.send('<h1>' + req.query.title + '</h1>');",
      '});',
    ].join('\n'),
  },
  {
    path: 'src/lib/etag.ts',
    content:
      "import { createHash } from 'crypto';\nexport const etag = (body: string) => createHash('md5').update(body).digest('hex');",
  },
  {
    path: 'scripts/calc.js',
    content: "app.post('/calc', (req, res) => res.json({ result: eval(req.body.expression) }));",
  },
  { path: 'README.md', content: '# demo' },
];

/** 규칙별로 다른 상황을 흉내 내는 가짜 AI */
function scriptedAi() {
  const evalCalls = { count: 0 };
  const ai = new FakeAiClient((request) => {
    const prompt = request.prompt;
    if (prompt.includes('규칙: VS-SQLI')) {
      return aiResponse({
        verdict: 'CONFIRMED',
        severity: 'CRITICAL',
        suggestedCode: "const rows = await db.query('SELECT * FROM users WHERE name = $1', [req.query.name]);",
      });
    }
    if (prompt.includes('규칙: VS-CRYPTO'))
      return aiResponse({ verdict: 'REJECTED', severity: 'LOW', explanation: 'ETag 용도라 보안 목적이 아닙니다.' });
    if (prompt.includes('규칙: VS-XSS'))
      return aiResponse({ verdict: 'CONFIRMED', severity: 'HIGH', suggestedCode: 'res.send(' });
    if (prompt.includes('규칙: VS-EVAL')) {
      evalCalls.count++;
      if (evalCalls.count === 1) return '형식 없는 응답';
      return aiResponse({
        verdict: 'CONFIRMED',
        severity: 'HIGH',
        suggestedCode: 'res.json({ result: evaluate(req.body.expression) });',
      });
    }
    return aiResponse({
      verdict: 'CONFIRMED',
      severity: 'CRITICAL',
      suggestedCode: 'const DB_PASSWORD = process.env.DB_PASSWORD;',
    });
  });
  return { ai, evalCalls };
}

let config: Config;
let db: Db;
let queue: ScanQueue;
let app: FastifyInstance;
let worker: ScanWorkerHandle;
let fakeAi: FakeAiClient;
let owner: TestUser;
let other: TestUser;

beforeAll(async () => {
  config = testConfig();
  db = await createTestDb(config);
  await resetDb(db);
  queue = createScanQueue(config.redisUrl, config.queueName, TEST_PREFIX);
  app = await buildApp({ config, db, queue });
  const { ai } = scriptedAi();
  fakeAi = ai;
  worker = createScanWorker({
    redisUrl: config.redisUrl,
    queueName: config.queueName,
    prefix: TEST_PREFIX,
    concurrency: 2,
    deps: { db, verifier: new AiVerifier(fakeAi), maxAiCalls: 30 },
  });
  owner = await signup(app);
  other = await signup(app);
});

afterAll(async () => {
  await worker?.close();
  await app?.close();
  await queue?.close();
  if (config) await obliterateQueue(config);
  await db?.end();
});

describe('인증', () => {
  it('같은 이메일로는 다시 가입할 수 없다 (409)', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/signup',
      payload: { email: owner.email.toUpperCase(), password: 'another-pass-1' },
    });
    expect(res.statusCode).toBe(409);
    expect(res.json()).toEqual({ error: { code: 'CONFLICT', message: '이미 가입된 이메일입니다' } });
  });

  it('로그인 성공 시 Bearer 토큰을 발급한다', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: { email: owner.email, password: owner.password },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().data).toMatchObject({ tokenType: 'Bearer', expiresIn: 7200 });
  });

  it('틀린 비밀번호와 없는 계정은 같은 오류를 돌려준다', async () => {
    const wrong = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: { email: owner.email, password: 'wrong-pass-1' },
    });
    const unknown = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: { email: 'nobody@example.com', password: 'wrong-pass-1' },
    });
    expect(wrong.statusCode).toBe(401);
    expect(unknown.statusCode).toBe(401);
    expect(wrong.json()).toEqual(unknown.json());
  });

  it('형식이 틀린 입력은 VALIDATION_ERROR', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/signup',
      payload: { email: 'not-an-email', password: 'short' },
    });
    expect(res.statusCode).toBe(400);
    expect(res.json().error.code).toBe('VALIDATION_ERROR');
  });

  it('토큰 없이·위조 토큰으로는 접근할 수 없다', async () => {
    expect((await app.inject({ method: 'GET', url: '/api/v1/users/me' })).statusCode).toBe(401);
    const forged = await app.inject({
      method: 'GET',
      url: '/api/v1/users/me',
      headers: { authorization: 'Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.' },
    });
    expect(forged.statusCode).toBe(401);
    const me = await app.inject({ method: 'GET', url: '/api/v1/users/me', headers: auth(owner) });
    expect(me.json().data).toMatchObject({ id: owner.id, email: owner.email });
  });
});

describe('코드 업로드 → 보안 스캔 → 결과 조회', () => {
  let scanId: number;

  it('업로드하면 202 + Location 으로 즉시 응답하고 워커가 비동기로 분석한다', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth(owner),
      payload: { name: '데모 프로젝트', files: FILES },
    });
    expect(res.statusCode).toBe(202);
    scanId = res.json().data.id;
    expect(res.json().data).toEqual({ id: scanId, status: 'QUEUED' });
    expect(res.headers.location).toBe(`/api/v1/scans/${scanId}`);

    const scan = await waitForScan(app, owner, scanId);
    expect(scan).toMatchObject({ status: 'COMPLETED', stage: null, fileCount: 4, errorMessage: null });
    // AI 가 오탐으로 판정한 CRYPTO 는 제외: CRITICAL 2(SECRET, SQLI) + HIGH 2(XSS, EVAL)
    expect(scan.counts).toEqual({ critical: 2, high: 2, medium: 0, low: 0 });
    expect(scan.score).toBe(70);
  });

  it('취약점 목록은 심각도 순이며 AI 오탐(REJECTED)은 기본으로 숨긴다', async () => {
    const res = await app.inject({
      method: 'GET',
      url: `/api/v1/scans/${scanId}/vulnerabilities`,
      headers: auth(owner),
    });
    const body = res.json();
    expect(body.meta).toEqual({ page: 1, size: 20, total: 4 });
    expect(body.data.map((v: { ruleCode: string }) => v.ruleCode).sort()).toEqual([
      'VS-EVAL',
      'VS-SECRET',
      'VS-SQLI',
      'VS-XSS',
    ]);
    expect(body.data.map((v: { severity: string }) => v.severity)).toEqual(['CRITICAL', 'CRITICAL', 'HIGH', 'HIGH']);

    const all = await app.inject({
      method: 'GET',
      url: `/api/v1/scans/${scanId}/vulnerabilities?includeRejected=true`,
      headers: auth(owner),
    });
    const crypto = all.json().data.find((v: { ruleCode: string }) => v.ruleCode === 'VS-CRYPTO');
    expect(crypto).toMatchObject({ aiVerdict: 'REJECTED', severity: 'LOW' });
  });

  it('심각도·OWASP·경로로 필터링한다', async () => {
    const get = async (query: string) =>
      (
        await app.inject({
          method: 'GET',
          url: `/api/v1/scans/${scanId}/vulnerabilities?${query}`,
          headers: auth(owner),
        })
      ).json();
    expect((await get('severity=CRITICAL')).meta.total).toBe(2);
    expect((await get('owasp=A03')).data.map((v: { ruleCode: string }) => v.ruleCode).sort()).toEqual([
      'VS-EVAL',
      'VS-SQLI',
      'VS-XSS',
    ]);
    expect((await get('path=src/')).meta.total).toBe(3);
    expect((await get('path=src%25')).meta.total).toBe(0); // LIKE 와일드카드는 문자 그대로 취급
    const bad = await app.inject({
      method: 'GET',
      url: `/api/v1/scans/${scanId}/vulnerabilities?severity=SEVERE`,
      headers: auth(owner),
    });
    expect(bad.statusCode).toBe(400);
  });

  it('AI 검증 결과: 유효 추천·재요청 후 성공·구문 오류 추천이 구분되어 저장된다', async () => {
    const list = (
      await app.inject({ method: 'GET', url: `/api/v1/scans/${scanId}/vulnerabilities`, headers: auth(owner) })
    ).json().data as Array<{ id: number; ruleCode: string }>;
    const detail = async (rule: string) => {
      const id = list.find((v) => v.ruleCode === rule)?.id;
      return (await app.inject({ method: 'GET', url: `/api/v1/vulnerabilities/${id}`, headers: auth(owner) })).json()
        .data;
    };
    const sqli = await detail('VS-SQLI');
    expect(sqli).toMatchObject({
      aiVerdict: 'CONFIRMED',
      suggestionStatus: 'VALID',
      aiModel: 'fake-model',
      startLine: 5,
    });
    expect(sqli.rule).toMatchObject({ code: 'VS-SQLI', cwe: 'CWE-89', owasp: 'A03', owaspName: 'Injection' });
    expect((await detail('VS-EVAL')).suggestionStatus).toBe('VALID'); // 1차 형식 오류 → 재요청 성공
    const xss = await detail('VS-XSS');
    expect(xss.suggestionStatus).toBe('INVALID');
    expect(xss.suggestionError).toBeTruthy();
    const secret = await detail('VS-SECRET');
    expect(secret.codeSnippet).not.toContain(SECRET_VALUE);
    expect(secret.codeSnippet).toContain('Tr0u*');
  });

  it('AI 에는 마스킹된 코드만 전송된다', () => {
    expect(fakeAi.requests.length).toBeGreaterThan(0);
    for (const request of fakeAi.requests) expect(request.prompt).not.toContain(SECRET_VALUE);
  });

  it('파일 목록과 하이라이팅용 원문·취약 구간을 돌려준다', async () => {
    const files = (
      await app.inject({ method: 'GET', url: `/api/v1/scans/${scanId}/files`, headers: auth(owner) })
    ).json().data;
    const readme = files.find((f: { path: string }) => f.path === 'README.md');
    expect(readme).toMatchObject({ status: 'SKIPPED', contentAvailable: false });
    const users = files.find((f: { path: string }) => f.path === 'src/routes/users.js');
    expect(users).toMatchObject({ status: 'ANALYZED', vulnerabilityCount: 3 });

    const res = await app.inject({
      method: 'GET',
      url: `/api/v1/scans/${scanId}/files/${users.id}`,
      headers: auth(owner),
    });
    const file = res.json().data;
    // 분석 후 보관 원문은 시크릿 값만 가려지고 나머지·줄 수는 그대로다.
    const original = FILES[0]?.content ?? '';
    expect(file.content).not.toContain(SECRET_VALUE);
    expect(file.content).toContain("const DB_PASSWORD = 'Tr0u*");
    expect(file.content.split('\n')).toHaveLength(original.split('\n').length);
    expect(file.content).toContain("res.send('<h1>' + req.query.title + '</h1>');");
    expect(file.highlights.map((h: { startLine: number }) => h.startLine)).toEqual([3, 5, 6]);
  });

  it('피드백: 유효 추천은 채택을 기록하고, 추천이 무효면 409', async () => {
    const list = (
      await app.inject({ method: 'GET', url: `/api/v1/scans/${scanId}/vulnerabilities`, headers: auth(owner) })
    ).json().data as Array<{ id: number; ruleCode: string }>;
    const id = (rule: string) => list.find((v) => v.ruleCode === rule)?.id;

    const accepted = await app.inject({
      method: 'PATCH',
      url: `/api/v1/vulnerabilities/${id('VS-SQLI')}`,
      headers: auth(owner),
      payload: { adoption: 'ACCEPTED' },
    });
    expect(accepted.statusCode).toBe(200);
    expect(accepted.json().data).toMatchObject({ adoption: 'ACCEPTED' });
    expect(accepted.json().data.feedbackAt).toBeTruthy();

    const invalid = await app.inject({
      method: 'PATCH',
      url: `/api/v1/vulnerabilities/${id('VS-XSS')}`,
      headers: auth(owner),
      payload: { adoption: 'ACCEPTED' },
    });
    expect(invalid.statusCode).toBe(409);

    const empty = await app.inject({
      method: 'PATCH',
      url: `/api/v1/vulnerabilities/${id('VS-XSS')}`,
      headers: auth(owner),
      payload: {},
    });
    expect(empty.statusCode).toBe(400);
  });

  it('오탐 신고는 점수 계산에서 제외된다', async () => {
    const list = (
      await app.inject({ method: 'GET', url: `/api/v1/scans/${scanId}/vulnerabilities`, headers: auth(owner) })
    ).json().data as Array<{ id: number; ruleCode: string }>;
    const xss = list.find((v) => v.ruleCode === 'VS-XSS')?.id;
    const res = await app.inject({
      method: 'PATCH',
      url: `/api/v1/vulnerabilities/${xss}`,
      headers: auth(owner),
      payload: { status: 'FALSE_POSITIVE' },
    });
    expect(res.json().data.status).toBe('FALSE_POSITIVE');
    const scan = (await app.inject({ method: 'GET', url: `/api/v1/scans/${scanId}`, headers: auth(owner) })).json()
      .data;
    expect(scan.counts).toEqual({ critical: 2, high: 1, medium: 0, low: 0 });
    expect(scan.score).toBe(75);
  });

  it('지표: 탐지 정확도와 채택률을 계산한다', async () => {
    const metrics = (await app.inject({ method: 'GET', url: '/api/v1/metrics', headers: auth(owner) })).json().data;
    expect(metrics.detection).toMatchObject({ rulesCovered: RULES.length, cases: BENCHMARK_CASES.length });
    expect(metrics.detection.precision).toBeGreaterThanOrEqual(0.8);
    expect(metrics.detection.recall).toBeGreaterThanOrEqual(0.8);
    // 유효 추천: SQLI, EVAL, SECRET → 그중 1건 채택
    expect(metrics.adoption).toEqual({ eligible: 3, accepted: 1, rejected: 0, pending: 2, rate: 0.333 });
    expect(metrics.falsePositive).toEqual({ reported: 1, total: 4, rate: 0.25 });
    expect(metrics.scans).toMatchObject({ total: 1, completed: 1, failed: 0, completionRate: 1 });
  });

  it('다른 사용자는 스캔·파일·취약점에 접근할 수 없다 (404)', async () => {
    const vulnId = (
      await app.inject({ method: 'GET', url: `/api/v1/scans/${scanId}/vulnerabilities`, headers: auth(owner) })
    ).json().data[0].id;
    const urls = [
      `/api/v1/scans/${scanId}`,
      `/api/v1/scans/${scanId}/files`,
      `/api/v1/scans/${scanId}/files/1`,
      `/api/v1/scans/${scanId}/vulnerabilities`,
      `/api/v1/vulnerabilities/${vulnId}`,
    ];
    for (const url of urls) {
      const res = await app.inject({ method: 'GET', url, headers: auth(other) });
      expect(res.statusCode, url).toBe(404);
    }
    const patch = await app.inject({
      method: 'PATCH',
      url: `/api/v1/vulnerabilities/${vulnId}`,
      headers: auth(other),
      payload: { status: 'FALSE_POSITIVE' },
    });
    expect(patch.statusCode).toBe(404);
    const del = await app.inject({ method: 'DELETE', url: `/api/v1/scans/${scanId}`, headers: auth(other) });
    expect(del.statusCode).toBe(404);
    const list = (await app.inject({ method: 'GET', url: '/api/v1/scans', headers: auth(other) })).json();
    expect(list.meta.total).toBe(0);
  });

  it('스캔을 삭제하면 업로드 원문과 결과도 함께 지워진다', async () => {
    const res = await app.inject({ method: 'DELETE', url: `/api/v1/scans/${scanId}`, headers: auth(owner) });
    expect(res.statusCode).toBe(204);
    expect((await app.inject({ method: 'GET', url: `/api/v1/scans/${scanId}`, headers: auth(owner) })).statusCode).toBe(
      404,
    );
    const { rows } = await db.query('SELECT COUNT(*)::int AS n FROM scan_files WHERE scan_id = $1', [scanId]);
    expect(rows[0].n).toBe(0);
  });
});

describe('업로드 검증', () => {
  const upload = (files: Array<{ path: string; content: string }>, user = owner) =>
    app.inject({ method: 'POST', url: '/api/v1/scans', headers: auth(user), payload: { name: 'x', files } });

  it('상위 경로(..)·절대 드라이브 경로는 거부한다', async () => {
    const res = await upload([{ path: '../../etc/passwd', content: 'x' }]);
    expect(res.statusCode).toBe(400);
    expect(res.json().error.code).toBe('VALIDATION_ERROR');
  });

  it('분석 가능한 파일이 하나도 없으면 400', async () => {
    const res = await upload([{ path: 'logo.png', content: 'x' }]);
    expect(res.statusCode).toBe(400);
  });

  it('중복 경로는 거부한다', async () => {
    const res = await upload([
      { path: 'a.js', content: '1' },
      { path: './a.js', content: '2' },
    ]);
    expect(res.statusCode).toBe(400);
  });

  it('업로드 크기 제한을 넘으면 413 PAYLOAD_TOO_LARGE', async () => {
    const small = await buildApp({ config: { ...config, uploadMaxBytes: 2_000 }, db, queue });
    try {
      const res = await small.inject({
        method: 'POST',
        url: '/api/v1/scans',
        headers: auth(owner),
        payload: { name: 'big', files: [{ path: 'big.js', content: 'x'.repeat(5_000) }] },
      });
      expect(res.statusCode).toBe(413);
      expect(res.json().error.code).toBe('PAYLOAD_TOO_LARGE');
    } finally {
      await small.close();
    }
  });

  it('로그인 시도 횟수를 제한한다 (429 RATE_LIMITED)', async () => {
    const limited = await buildApp({ config: { ...config, authRateLimitMax: 3 }, db, queue });
    try {
      const attempt = () =>
        limited.inject({
          method: 'POST',
          url: '/api/v1/auth/login',
          payload: { email: owner.email, password: 'wrong-pass-1' },
        });
      for (let i = 0; i < 3; i++) expect((await attempt()).statusCode).toBe(401);
      const blocked = await attempt();
      expect(blocked.statusCode).toBe(429);
      expect(blocked.json().error.code).toBe('RATE_LIMITED');
    } finally {
      await limited.close();
    }
  });
});

describe('공통 규격', () => {
  it('없는 경로도 공통 오류 형식으로 응답한다', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/v1/nope' });
    expect(res.statusCode).toBe(404);
    expect(res.json()).toEqual({ error: { code: 'NOT_FOUND', message: '요청한 경로를 찾을 수 없습니다' } });
  });

  it('보안 헤더를 붙인다', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/v1/rules' });
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-frame-options']).toBe('DENY');
    expect(res.headers['content-security-policy']).toContain("default-src 'none'");
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('규칙·가이드 API', async () => {
    const list = (await app.inject({ method: 'GET', url: '/api/v1/rules?owasp=A03' })).json().data;
    expect(list.map((r: { code: string }) => r.code)).toEqual(['VS-SQLI', 'VS-NOSQL', 'VS-CMDI', 'VS-XSS', 'VS-EVAL']);
    const rule = (await app.inject({ method: 'GET', url: '/api/v1/rules/VS-JWT' })).json().data;
    expect(rule.guideMd).toContain('## 안전한 코드');
    expect((await app.inject({ method: 'GET', url: '/api/v1/rules/VS-NOPE' })).statusCode).toBe(404);
  });

  it('OpenAPI 문서에 API 15개가 등재된다', async () => {
    const spec = (await app.inject({ method: 'GET', url: '/docs/json' })).json();
    const operations = Object.values(spec.paths as Record<string, object>).flatMap((methods) => Object.keys(methods));
    expect(operations).toHaveLength(15);
  });
});
