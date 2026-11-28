/**
 * 코드 업로드 → 보안 스캔(실제 BullMQ 워커) → 결과 조회 → 피드백 → 지표 까지 end-to-end 검증.
 * PostgreSQL(테스트 DB)·Redis 는 실제 인스턴스를 쓰고 AI 만 가짜 클라이언트로 바꾼다.
 */
import { createHash } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';
import { BENCHMARK_CASES } from '../src/benchmark/cases.js';
import type { Config } from '../src/config.js';
import type { Db } from '../src/db/pool.js';
import { JwtService } from '../src/lib/jwt.js';
import { AiVerifier } from '../src/pipeline/ai-verifier.js';
import { DependencyChecker } from '../src/pipeline/dependencies.js';
import { createScanQueue, type ScanQueue } from '../src/pipeline/queue.js';
import { notifyScan, ScanEventHub } from '../src/pipeline/scan-events.js';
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

/** 의존성 점검용 가짜 OSV·npm: lodash 4.17.15 만 취약, reqeust-helper 는 없는 패키지 */
const dependencyLookups: string[] = [];
const fakeDependencyChecker = new DependencyChecker(
  {
    query: async (packages) => {
      dependencyLookups.push(...packages.map((p) => `${p.name}@${p.version}`));
      return packages.map((p) =>
        p.name === 'lodash' && p.version === '4.17.15'
          ? [
              {
                id: 'GHSA-35jh-r3h4-6jhm',
                aliases: ['CVE-2021-23337'],
                summary: 'Command Injection in lodash',
                severity: 'HIGH' as const,
                fixed: { lodash: ['4.17.21'] },
              },
            ]
          : [],
      );
    },
  },
  {
    inspect: async (name) =>
      name === 'reqeust-helper'
        ? { exists: false, createdAt: null, weeklyDownloads: null }
        : { exists: true, createdAt: null, weeklyDownloads: 1_000_000 },
  },
);

let config: Config;
let db: Db;
let queue: ScanQueue;
let app: FastifyInstance;
let worker: ScanWorkerHandle;
let fakeAi: FakeAiClient;
let owner: TestUser;
let other: TestUser;

beforeAll(async () => {
  // API 는 키가 있는지만 본다 (실제 호출은 워커의 가짜 AI 가 받는다)
  config = testConfig({ anthropicApiKey: 'test-key-not-used' });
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
    deps: { db, verifier: new AiVerifier(fakeAi), maxAiCalls: 30, dependencyChecker: fakeDependencyChecker },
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
    expect(res.json().data).toMatchObject({
      tokenType: 'Bearer',
      expiresIn: new JwtService(config.jwtSecret, config.jwtTtl).expiresInSeconds,
    });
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

describe('Refresh Token', () => {
  type InjectResponse = Awaited<ReturnType<FastifyInstance['inject']>>;
  const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
  const refreshCookie = (res: InjectResponse) => res.cookies.find((c) => c.name === 'vibesec_rt');
  const login = async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: { email: owner.email, password: owner.password },
    });
    return refreshCookie(res)?.value ?? '';
  };
  const refresh = (token?: string) =>
    app.inject({ method: 'POST', url: '/api/v1/auth/refresh', cookies: token ? { vibesec_rt: token } : {} });

  it('로그인하면 httpOnly·SameSite=Strict 쿠키로 주고, DB 에는 해시만 저장한다', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: { email: owner.email, password: owner.password },
    });
    const cookie = refreshCookie(res);
    expect(cookie).toMatchObject({
      httpOnly: true,
      sameSite: 'Strict',
      path: '/api/v1/auth',
      maxAge: config.refreshTtlDays * 86_400,
    });
    const { rows } = await db.query('SELECT token_hash FROM refresh_tokens WHERE token_hash = $1', [
      sha256(cookie?.value ?? ''),
    ]);
    expect(rows).toHaveLength(1);
    const raw = await db.query('SELECT 1 FROM refresh_tokens WHERE token_hash = $1', [cookie?.value]);
    expect(raw.rows).toHaveLength(0);
  });

  it('갱신하면 새 Access Token 과 새 Refresh Token 을 주고, 새 Access Token 으로 API 를 쓸 수 있다', async () => {
    const first = await login();
    const res = await refresh(first);
    expect(res.statusCode).toBe(200);
    const next = refreshCookie(res)?.value;
    expect(next).toBeTruthy();
    expect(next).not.toBe(first);
    const me = await app.inject({
      method: 'GET',
      url: '/api/v1/users/me',
      headers: { authorization: `Bearer ${res.json().data.accessToken}` },
    });
    expect(me.json().data).toMatchObject({ id: owner.id });
  });

  it('교체된 토큰은 유예 시간 안에는 Access Token 만 다시 주고, 그 뒤 재사용되면 그 로그인의 토큰을 모두 폐기한다', async () => {
    const first = await login();
    const rotated = refreshCookie(await refresh(first))?.value ?? '';

    const concurrent = await refresh(first); // 다른 탭이 거의 동시에 갱신
    expect(concurrent.statusCode).toBe(200);
    expect(refreshCookie(concurrent)).toBeUndefined(); // 쿠키는 이미 새 토큰

    // 유예 시간이 지난 뒤 옛 토큰이 다시 오면 탈취로 본다
    await db.query(`UPDATE refresh_tokens SET used_at = now() - interval '1 minute' WHERE token_hash = $1`, [
      sha256(first),
    ]);
    const reused = await refresh(first);
    expect(reused.statusCode).toBe(401);
    expect(refreshCookie(reused)?.value).toBe(''); // 쿠키 삭제
    expect((await refresh(rotated)).statusCode).toBe(401); // 같은 로그인의 새 토큰도 폐기
  });

  it('로그아웃하면 그 로그인의 토큰을 폐기하고 쿠키를 지운다. 쿠키 없이 갱신하면 401', async () => {
    const token = await login();
    const other = await login(); // 다른 브라우저 로그인은 유지돼야 한다
    const out = await app.inject({ method: 'POST', url: '/api/v1/auth/logout', cookies: { vibesec_rt: token } });
    expect(out.statusCode).toBe(204);
    expect(refreshCookie(out)?.value).toBe('');
    expect((await refresh(token)).statusCode).toBe(401);
    expect((await refresh(other)).statusCode).toBe(200);
    expect((await refresh()).statusCode).toBe(401);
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
    // 업로드 스캔에는 GitHub PR 정보가 없다 (결과 화면에 "PR 로 돌아가기"를 표시하지 않음)
    expect(scan).toMatchObject({
      status: 'COMPLETED',
      stage: null,
      fileCount: 4,
      errorMessage: null,
      pullRequest: null,
    });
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
    // 외부 데이터(OSV·npm)로 판정하는 의존성 규칙은 오프라인 벤치마크 대상이 아니다.
    expect(metrics.detection).toMatchObject({
      rulesCovered: RULES.filter((r) => !r.external).length,
      cases: BENCHMARK_CASES.length,
    });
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

describe('추천 재생성·버전 관리', () => {
  let vulnId: number;

  const listSuggestions = async (user = owner) =>
    (
      await app.inject({ method: 'GET', url: `/api/v1/vulnerabilities/${vulnId}/suggestions`, headers: auth(user) })
    ).json().data as Array<{
      version: number;
      status: string;
      code: string | null;
      current: boolean;
      adopted: boolean;
    }>;
  const regenerate = (payload: object = {}, user = owner) =>
    app.inject({
      method: 'POST',
      url: `/api/v1/vulnerabilities/${vulnId}/suggestions`,
      headers: auth(user),
      payload,
    });
  /** 최신 버전이 PENDING 을 벗어날 때까지 기다린다 (워커가 채움) */
  async function waitForLatest() {
    for (let i = 0; i < 100; i++) {
      const [latest] = await listSuggestions();
      if (latest && latest.status !== 'PENDING') return latest;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    throw new Error('추천 재생성이 끝나지 않았습니다');
  }

  beforeAll(async () => {
    const upload = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth(owner),
      payload: { name: '추천 재생성', files: FILES.slice(0, 1) },
    });
    const scanId = upload.json().data.id;
    await waitForScan(app, owner, scanId);
    const list = await app.inject({
      method: 'GET',
      url: `/api/v1/scans/${scanId}/vulnerabilities`,
      headers: auth(owner),
    });
    vulnId = list.json().data.find((v: { ruleCode: string }) => v.ruleCode === 'VS-SQLI').id;
  });

  it('스캔 때 만든 추천이 1번 버전으로 남는다', async () => {
    expect(await listSuggestions()).toEqual([
      expect.objectContaining({ version: 1, status: 'VALID', current: true, adopted: false }),
    ]);
  });

  it('다시 만들면 202 + PENDING 을 응답하고, 워커가 이전 추천·요청 방향을 함께 보내 2번 버전을 만든다', async () => {
    const res = await regenerate({ hint: '  ORM 없이\n파라미터 바인딩으로  ' });
    expect(res.statusCode).toBe(202);
    expect(res.headers.location).toBe(`/api/v1/vulnerabilities/${vulnId}/suggestions`);
    expect(res.json().data).toMatchObject({ version: 2, status: 'PENDING', hint: 'ORM 없이 파라미터 바인딩으로' });

    expect(await waitForLatest()).toMatchObject({ version: 2, status: 'VALID', current: true });
    const prompt = fakeAi.requests.at(-1)?.prompt ?? '';
    expect(prompt).toContain('이전에 제안한 수정 코드');
    expect(prompt).toContain('사용자가 바라는 수정 방향: ORM 없이 파라미터 바인딩으로');
    const detail = await app.inject({ method: 'GET', url: `/api/v1/vulnerabilities/${vulnId}`, headers: auth(owner) });
    expect(detail.json().data).toMatchObject({ suggestionVersion: 2, suggestionStatus: 'VALID' });
  });

  it('보여 줄 버전을 고르고 채택하면 채택한 버전 번호가 남는다', async () => {
    const res = await app.inject({
      method: 'PATCH',
      url: `/api/v1/vulnerabilities/${vulnId}`,
      headers: auth(owner),
      payload: { suggestionVersion: 1, adoption: 'ACCEPTED' },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().data).toMatchObject({ suggestionVersion: 1, adoption: 'ACCEPTED', adoptedVersion: 1 });
    const versions = await listSuggestions();
    expect(versions.find((v) => v.version === 1)).toMatchObject({ current: true, adopted: true });
    const missing = await app.inject({
      method: 'PATCH',
      url: `/api/v1/vulnerabilities/${vulnId}`,
      headers: auth(owner),
      payload: { suggestionVersion: 9 },
    });
    expect(missing.statusCode).toBe(404);
  });

  it('만드는 중이면 409, 남의 취약점은 404, 최대 5개를 넘으면 409', async () => {
    await db.query(`INSERT INTO suggestions (vulnerability_id, version, status) VALUES ($1, 99, 'PENDING')`, [vulnId]);
    expect((await regenerate()).statusCode).toBe(409);
    await db.query('DELETE FROM suggestions WHERE vulnerability_id = $1 AND version = 99', [vulnId]);

    expect((await regenerate({}, other)).statusCode).toBe(404);
    expect(
      (await app.inject({ method: 'GET', url: `/api/v1/vulnerabilities/${vulnId}/suggestions`, headers: auth(other) }))
        .statusCode,
    ).toBe(404);

    for (let version = 3; version <= 5; version++) {
      expect((await regenerate()).statusCode).toBe(202);
      expect(await waitForLatest()).toMatchObject({ version });
    }
    const over = await regenerate();
    expect(over.statusCode).toBe(409);
    expect(over.json().error.message).toContain('최대 5개');
  });

  it('AI 가 설정되지 않은 서버는 409 로 알린다', async () => {
    const noAi = await buildApp({ config: { ...config, anthropicApiKey: undefined }, db, queue });
    const res = await noAi.inject({
      method: 'POST',
      url: `/api/v1/vulnerabilities/${vulnId}/suggestions`,
      headers: auth(owner),
      payload: {},
    });
    expect(res.statusCode).toBe(409);
    await noAi.close();
  });
});

describe('프로젝트 추이', () => {
  let projectId: number;

  const uploadInto = async (projectName: string, files: typeof FILES) => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth(owner),
      payload: { name: `추이 ${projectName}`, projectName, files },
    });
    expect(res.statusCode).toBe(202);
    const scanId: number = res.json().data.id;
    await waitForScan(app, owner, scanId);
    return scanId;
  };

  it('같은 이름(대소문자 무시)으로 올리면 한 프로젝트로 묶이고, 목록에 최근 점수와 변화가 나온다', async () => {
    await uploadInto('Demo App', FILES); // 70점
    const second = await uploadInto('demo app', FILES.slice(2, 3)); // eval 하나만 남음 → 95점

    const list = await app.inject({ method: 'GET', url: '/api/v1/projects', headers: auth(owner) });
    const project = list.json().data.find((p: { name: string }) => p.name === 'Demo App');
    expect(project).toMatchObject({ scanCount: 2, latestScore: 95, previousScore: 70, recentScores: [70, 95] });
    projectId = project.id;

    const scan = await app.inject({ method: 'GET', url: `/api/v1/scans/${second}`, headers: auth(owner) });
    expect(scan.json().data.project).toEqual({ id: projectId, name: 'Demo App' });
    const filtered = await app.inject({
      method: 'GET',
      url: `/api/v1/scans?projectId=${projectId}`,
      headers: auth(owner),
    });
    expect(filtered.json().meta.total).toBe(2);
  });

  it('상세는 오래된 순 점수·심각도와 직전 스캔 대비 규칙별 변화를 준다', async () => {
    const res = await app.inject({ method: 'GET', url: `/api/v1/projects/${projectId}`, headers: auth(owner) });
    const data = res.json().data;
    expect(data.trend.map((t: { score: number }) => t.score)).toEqual([70, 95]);
    expect(data.trend[1].counts).toEqual({ critical: 0, high: 1, medium: 0, low: 0 });
    expect(data.ruleChanges).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ ruleCode: 'VS-EVAL', latest: 1, previous: 1 }),
        expect.objectContaining({ ruleCode: 'VS-SQLI', ruleName: 'SQL Injection', latest: 0, previous: 1 }),
      ]),
    );
  });

  it('남의 프로젝트는 404', async () => {
    const res = await app.inject({ method: 'GET', url: `/api/v1/projects/${projectId}`, headers: auth(other) });
    expect(res.statusCode).toBe(404);
    const list = await app.inject({ method: 'GET', url: '/api/v1/projects', headers: auth(other) });
    expect(list.json().data).toEqual([]);
  });
});

describe('실시간 진행 (SSE)', () => {
  /** text/event-stream 본문에서 status 이벤트의 data 만 꺼낸다 */
  const statusEvents = (body: string) =>
    body
      .split('\n\n')
      .filter((block) => block.startsWith('event: status'))
      .map((block) => JSON.parse(block.slice(block.indexOf('data: ') + 6)));

  it('워커 진행을 status 이벤트로 보내고, 완료하면 마지막 이벤트 뒤 연결을 닫는다', async () => {
    const address = await app.listen({ port: 0, host: '127.0.0.1' });
    const upload = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth(owner),
      payload: { name: 'SSE 확인', files: FILES },
    });
    const scanId = upload.json().data.id;
    const res = await fetch(`${address}/api/v1/scans/${scanId}/events`, { headers: auth(owner) });
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/event-stream');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    // 서버가 완료 뒤 연결을 닫아야 text() 가 끝난다
    const events = statusEvents(await res.text());
    expect(events.at(-1)).toMatchObject({ id: scanId, status: 'COMPLETED', score: 70, progress: null });
  });

  it('남의 스캔은 스트림을 열기 전에 404, 토큰이 없으면 401', async () => {
    const upload = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth(owner),
      payload: { name: 'SSE 권한', files: FILES.slice(2, 3) },
    });
    const scanId = upload.json().data.id;
    const forbidden = await app.inject({ method: 'GET', url: `/api/v1/scans/${scanId}/events`, headers: auth(other) });
    expect(forbidden.statusCode).toBe(404);
    expect(forbidden.json().error.code).toBe('NOT_FOUND');
    const anonymous = await app.inject({ method: 'GET', url: `/api/v1/scans/${scanId}/events` });
    expect(anonymous.statusCode).toBe(401);
  });

  it('워커의 pg_notify 알림이 LISTEN 구독자에게 전달된다', async () => {
    const hub = new ScanEventHub(db);
    await hub.ready();
    const received = new Promise((resolve) => hub.subscribe(999_001, resolve));
    await notifyScan(db, { scanId: 999_001, done: 1, total: 3 });
    await expect(received).resolves.toEqual({ scanId: 999_001, done: 1, total: 3 });
    await hub.close();
  });
});

describe('AI 검증 선택', () => {
  it('끄고 올리면 코드가 AI 로 가지 않고 AST 결과만 남으며, 추천 재생성도 막힌다', async () => {
    // 다른 테스트가 남긴 스캔의 AI 요청이 섞일 수 있어 개수가 아니라 이 파일 경로가 담긴 요청이 없는지 본다.
    const path = 'src/no-ai-consent.js';
    const sentToAi = () => fakeAi.requests.some((r) => r.prompt.includes(path));
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth(owner),
      payload: { name: 'AI 없이', aiAnalysis: false, files: [{ path, content: FILES[2]?.content ?? '' }] },
    });
    expect(res.statusCode).toBe(202);
    const scanId = res.json().data.id;
    const scan = await waitForScan(app, owner, scanId);
    expect(scan).toMatchObject({ status: 'COMPLETED', aiEnabled: false, counts: { high: 1 } });
    expect(sentToAi()).toBe(false);

    const vulns = (
      await app.inject({ method: 'GET', url: `/api/v1/scans/${scanId}/vulnerabilities`, headers: auth(owner) })
    ).json().data;
    expect(vulns.map((v: { aiVerdict: string }) => v.aiVerdict)).toEqual(['UNVERIFIED']);
    const regenerate = await app.inject({
      method: 'POST',
      url: `/api/v1/vulnerabilities/${vulns[0].id}/suggestions`,
      headers: auth(owner),
      payload: {},
    });
    expect(regenerate.statusCode).toBe(409);
    expect(regenerate.json().error.message).toContain('AI 검증을 끄고');
    expect(sentToAi()).toBe(false);

    const report = await app.inject({ method: 'GET', url: `/api/v1/scans/${scanId}/report`, headers: auth(owner) });
    expect(report.body).toContain('사용 안 함 (사용자 선택)');
  });

  it('값을 주지 않으면 AI 검증을 쓴다 (기존 API 호환)', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth(owner),
      payload: { name: 'AI 기본값', files: FILES.slice(2, 3) },
    });
    const scan = await waitForScan(app, owner, res.json().data.id);
    expect(scan.aiEnabled).toBe(true);
    const bad = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth(owner),
      payload: { name: '형식 오류', aiAnalysis: 'no', files: FILES.slice(2, 3) },
    });
    expect(bad.statusCode).toBe(400);
  });
});

describe('의존성 점검', () => {
  const manifest = JSON.stringify(
    {
      name: 'shop',
      dependencies: { lodash: '^4.17.15', express: '^5.1.0' },
      devDependencies: { 'reqeust-helper': '1.0.0' },
    },
    null,
    2,
  );
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/lodash': { version: '4.17.15' } } });
  const upload = (dependencyCheck?: boolean) =>
    app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth(owner),
      payload: {
        name: '의존성',
        ...(dependencyCheck === undefined ? {} : { dependencyCheck }),
        files: [
          { path: 'shop/package.json', content: manifest },
          { path: 'shop/package-lock.json', content: lock },
        ],
      },
    });

  it('package.json 의 취약 버전·없는 패키지를 찾고, 이 결과는 AI 로 보내지 않는다', async () => {
    const res = await upload();
    const scan = await waitForScan(app, owner, res.json().data.id);
    expect(scan).toMatchObject({ status: 'COMPLETED', dependencyCheck: true });
    expect(dependencyLookups).toEqual(expect.arrayContaining(['lodash@4.17.15', 'express@5.1.0']));

    const vulns = (
      await app.inject({ method: 'GET', url: `/api/v1/scans/${scan.id}/vulnerabilities`, headers: auth(owner) })
    ).json().data as Array<{ ruleCode: string; severity: string; aiVerdict: string; message: string; path: string }>;
    expect(vulns.map((v) => [v.ruleCode, v.severity, v.aiVerdict]).sort()).toEqual([
      ['VS-UNKNOWN-PKG', 'HIGH', 'UNVERIFIED'],
      ['VS-VULN-DEP', 'HIGH', 'UNVERIFIED'],
    ]);
    expect(vulns.find((v) => v.ruleCode === 'VS-VULN-DEP')?.message).toContain('4.17.21 이상으로 올리세요');
    expect(fakeAi.requests.some((r) => r.prompt.includes('shop/package.json'))).toBe(false);
  });

  it('끄고 올리면 외부에 조회하지 않는다', async () => {
    const before = dependencyLookups.length;
    const res = await upload(false);
    const scan = await waitForScan(app, owner, res.json().data.id);
    expect(scan).toMatchObject({ status: 'COMPLETED', dependencyCheck: false, counts: { critical: 0, high: 0 } });
    expect(dependencyLookups.length).toBe(before);
  });
});

describe('보고서 다운로드', () => {
  let scanId: number;
  const report = (query = '', user = owner, id = scanId) =>
    app.inject({ method: 'GET', url: `/api/v1/scans/${id}/report${query}`, headers: auth(user) });

  beforeAll(async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/scans',
      headers: auth(owner),
      payload: { name: '보고서 <데모>/v1', files: FILES },
    });
    scanId = res.json().data.id;
    await waitForScan(app, owner, scanId);
  });

  it('HTML: 첨부 파일로 내려 주고, 코드·이름은 이스케이프하며 시크릿 원문은 싣지 않는다', async () => {
    const res = await report();
    expect(res.statusCode).toBe(200);
    expect(res.headers['content-type']).toBe('text/html; charset=utf-8');
    expect(res.headers['content-disposition']).toBe(
      `attachment; filename="vibesec-scan-${scanId}.html"; filename*=UTF-8''${encodeURIComponent(`vibesec-보고서 _데모_v1-${scanId}.html`)}`,
    );
    const html = res.body;
    expect(html).toContain(`content="default-src 'none'; style-src 'unsafe-inline'"`);
    expect(html).not.toMatch(/<script/i);
    expect(html).toContain('<h1>보고서 &lt;데모&gt;/v1</h1>');
    expect(html).toContain('70<small> / 100');
    expect(html).toContain('취약점 상세 (4건, 심각도 순)');
    expect(html).toContain('SQL Injection');
    expect(html).toContain('&lt;h1&gt;');
    expect(html).not.toContain("'<h1>' +");
    expect(html).not.toContain('Tr0ub4dor');
    // AI 오탐(CRYPTO)은 상세가 아니라 제외 목록에 사유와 함께 나온다
    expect(html).toContain('점수에서 제외한 항목 (1건)');
    expect(html).toContain('ETag 용도라 보안 목적이 아닙니다.');
  });

  it('SARIF: 2.1.0 규격으로 규칙·결과·오탐 억제·추천 수정을 담는다', async () => {
    const res = await report('?format=sarif');
    expect(res.statusCode).toBe(200);
    expect(res.headers['content-type']).toBe('application/sarif+json; charset=utf-8');
    expect(res.headers['content-disposition']).toContain(`filename="vibesec-scan-${scanId}.sarif"`);
    const sarif = res.json();
    expect(sarif.version).toBe('2.1.0');
    const run = sarif.runs[0];
    expect(run.tool.driver.name).toBe('VibeSec');
    expect(run.tool.driver.rules).toHaveLength(RULES.length);
    const sqliRule = run.tool.driver.rules.find((r: { id: string }) => r.id === 'VS-SQLI');
    expect(sqliRule.properties.tags).toEqual(
      expect.arrayContaining(['security', 'external/cwe/cwe-89', 'owasp-top10-2021/A03']),
    );
    expect(Number(sqliRule.properties['security-severity'])).toBeGreaterThanOrEqual(9);

    // biome-ignore lint/suspicious/noExplicitAny: SARIF 결과 구조를 그대로 따라가며 검사한다
    const results: any[] = run.results;
    expect(results).toHaveLength(5);
    const byRule = (id: string) => results.find((r) => r.ruleId === id);
    const sqli = byRule('VS-SQLI');
    expect(sqli.level).toBe('error');
    expect(run.tool.driver.rules[sqli.ruleIndex].id).toBe('VS-SQLI');
    expect(sqli.locations[0].physicalLocation).toMatchObject({
      artifactLocation: { uri: 'src/routes/users.js', uriBaseId: '%SRCROOT%' },
      region: { startLine: 5, endLine: 5 },
    });
    expect(sqli.partialFingerprints.primaryLocationLineHash).toMatch(/^[0-9a-f]{16}:\d+$/);
    expect(sqli.fixes[0].artifactChanges[0].replacements[0]).toEqual({
      deletedRegion: { startLine: 5, endLine: 5 },
      insertedContent: {
        text: "const rows = await db.query('SELECT * FROM users WHERE name = $1', [req.query.name]);\n",
      },
    });
    expect(byRule('VS-CRYPTO').suppressions).toEqual([expect.objectContaining({ kind: 'external' })]);
    expect(byRule('VS-XSS').fixes).toBeUndefined(); // 구문 오류 추천은 수정안으로 넣지 않는다
    expect(res.body).not.toContain('Tr0ub4dor');
  });

  it('형식이 틀리면 400, 남의 스캔은 404, 토큰이 없으면 401, 분석이 안 끝났으면 409', async () => {
    expect((await report('?format=pdf')).statusCode).toBe(400);
    expect((await report('', other)).statusCode).toBe(404);
    expect((await app.inject({ method: 'GET', url: `/api/v1/scans/${scanId}/report` })).statusCode).toBe(401);
    const { rows } = await db.query<{ id: number }>(
      "INSERT INTO scans (user_id, name, file_count) VALUES ($1, '대기 중', 1) RETURNING id",
      [owner.id],
    );
    const queued = await report('', owner, rows[0]?.id);
    expect(queued.statusCode).toBe(409);
    expect(queued.json().error.code).toBe('CONFLICT');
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
    for (const { code } of RULES) {
      const res = await app.inject({ method: 'GET', url: `/api/v1/rules/${code}` });
      expect(res.statusCode, code).toBe(200);
    }
  });

  it('OpenAPI 문서에 MVP API 15개와 2차 범위·GitHub 연동 API 가 등재된다', async () => {
    const spec = (await app.inject({ method: 'GET', url: '/docs/json' })).json();
    const operations = Object.entries(spec.paths as Record<string, object>).flatMap(([path, methods]) =>
      Object.keys(methods).map((method) => `${method.toUpperCase()} ${path}`),
    );
    const secondPhase = [
      'POST /api/v1/auth/refresh',
      'POST /api/v1/auth/logout',
      'GET /api/v1/scans/{scanId}/events',
      'GET /api/v1/vulnerabilities/{vulnId}/suggestions',
      'POST /api/v1/vulnerabilities/{vulnId}/suggestions',
      'GET /api/v1/projects',
      'GET /api/v1/projects/{projectId}',
      'GET /api/v1/scans/{scanId}/report',
    ];
    const github = [
      'POST /api/v1/webhooks/github',
      'GET /api/v1/github/installations',
      'POST /api/v1/github/installations',
      'POST /api/v1/github/link-state',
      'PATCH /api/v1/github/installations/{installationId}',
      'DELETE /api/v1/github/installations/{installationId}',
    ];
    expect(operations).toEqual(expect.arrayContaining([...secondPhase, ...github]));
    expect(operations).toHaveLength(15 + secondPhase.length + github.length);
  });
});

describe('보안 헤더', () => {
  const COMMON = {
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    'cross-origin-resource-policy': 'same-origin',
  };
  const API_CSP = "default-src 'none'; frame-ancestors 'none'";

  it('정상·인증 실패·없는 경로 응답 모두에 붙고, API 응답은 캐시하지 않는다', async () => {
    const responses = await Promise.all([
      app.inject({ method: 'GET', url: '/health' }),
      app.inject({ method: 'GET', url: '/api/v1/projects', headers: auth(owner) }),
      app.inject({ method: 'GET', url: '/api/v1/projects' }),
      app.inject({ method: 'GET', url: '/api/v1/no-such-route' }),
    ]);
    expect(responses.map((r) => r.statusCode)).toEqual([200, 200, 401, 404]);
    for (const res of responses) {
      expect(res.headers, res.raw.req.url).toMatchObject({ ...COMMON, 'content-security-policy': API_CSP });
      expect(res.headers['x-powered-by'], res.raw.req.url).toBeUndefined();
    }
    for (const res of responses.slice(1)) expect(res.headers['cache-control']).toBe('no-store');
    // 개발·테스트 환경에서는 HSTS 를 보내지 않는다 (localhost 를 https 로 고정하지 않도록)
    expect(responses[0]?.headers['strict-transport-security']).toBeUndefined();
  });

  it('API 문서(/docs)는 Swagger UI 가 자체 CSP 를 쓰므로 API CSP 만 빼고 나머지는 붙는다', async () => {
    // /docs 는 Swagger UI 페이지로 리다이렉트할 수 있지만, 헤더는 상태 코드와 상관없이 붙는다
    const res = await app.inject({ method: 'GET', url: '/docs' });
    expect(res.statusCode).toBeLessThan(400);
    expect(res.headers).toMatchObject(COMMON);
    expect(res.headers['content-security-policy']).not.toBe(API_CSP);
  });

  it('운영 환경에서는 HSTS 를 보낸다', async () => {
    const prod = await buildApp({ config: { ...config, nodeEnv: 'production' }, db, queue });
    try {
      const res = await prod.inject({ method: 'GET', url: '/health' });
      expect(res.headers['strict-transport-security']).toBe('max-age=31536000; includeSubDomains');
      expect(res.headers).toMatchObject({ ...COMMON, 'content-security-policy': API_CSP });
    } finally {
      await prod.close();
    }
  });
});
