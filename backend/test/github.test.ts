/**
 * GitHub App 연동 통합 테스트: 가짜 GitHub 서버(test/fake-github.ts) + 실제 PostgreSQL·Redis·BullMQ 워커.
 * 작업의 끝나는 기준을 그대로 확인한다.
 * 1) 취약한 코드가 든 PR → PR 코멘트 (점수·심각도별 개수·주요 취약점·결과 링크)
 * 2) 같은 PR 에 커밋 추가 → 새 코멘트 없이 기존 코멘트 갱신
 * 3) 서명이 틀린 Webhook 은 401, 같은 Delivery ID 는 한 번만 처리
 * 4) 결과 링크는 설치를 연결한 사용자만 (다른 사용자는 404)
 */
import { createHash, createHmac, generateKeyPairSync, randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { jwtVerify } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';
import { type Config, loadConfig } from '../src/config.js';
import type { Db } from '../src/db/pool.js';
import { GitHubClient } from '../src/github/client.js';
import { COMMENT_MARKER, inlineCode, renderScanComment } from '../src/github/comment.js';
import { enqueueCommentIfGithub, type GithubWorkerDeps, publishScanComment } from '../src/github/pr-scan.js';
import { InvalidWebhookError, parseWebhook, verifySignature } from '../src/github/webhook.js';
import { createScanQueue, type ScanQueue } from '../src/pipeline/queue.js';
import { createScanWorker, type ScanWorkerHandle } from '../src/pipeline/scan-worker.js';
import { FakeGitHub } from './fake-github.js';
import {
  auth,
  createTestDb,
  obliterateQueue,
  resetDb,
  signup,
  TEST_PREFIX,
  type TestUser,
  testConfig,
} from './helpers.js';

const SECRET = 'test-webhook-secret-0123456789abcdef';
const INSTALLATION_ID = 5001;
const REPO = { id: 7001, fullName: 'kim/demo', private: true };
const OTHER_REPO = { id: 7002, fullName: 'kim/other', private: false };
/** 40자리 16진수 커밋 SHA */
const sha = (n: number) => n.toString(16).padStart(40, 'a');

const VULNERABLE = [
  "const express = require('express');",
  'const app = express();',
  "app.get('/users', async (req, res) => {",
  `  const rows = await db.query("SELECT * FROM users WHERE name = '" + req.query.name + "'");`,
  '  res.json(rows);',
  '});',
].join('\n');

const SAFE = "app.get('/users', (req, res) => res.json([]));";

let fake: FakeGitHub;
let config: Config;
let db: Db;
let queue: ScanQueue;
let app: FastifyInstance;
let worker: ScanWorkerHandle;
let githubDeps: GithubWorkerDeps;
let owner: TestUser;
let other: TestUser;

beforeAll(async () => {
  fake = new FakeGitHub();
  await fake.start();
  config = testConfig({
    publicUrl: 'https://vibesec.test',
    github: {
      appId: fake.appId,
      slug: fake.slug,
      privateKey: fake.privateKey,
      webhookSecret: SECRET,
      apiUrl: fake.url,
      webUrl: 'https://github.test',
      scansPerHour: 30,
    },
  });
  db = await createTestDb(config);
  await resetDb(db);
  queue = createScanQueue(config.redisUrl, config.queueName, TEST_PREFIX);
  app = await buildApp({ config, db, queue });
  githubDeps = {
    db,
    client: new GitHubClient({ apiUrl: fake.url, appId: fake.appId, privateKey: fake.privateKey }),
    queue,
    publicUrl: config.publicUrl,
    slug: fake.slug,
    uploadMaxFiles: config.uploadMaxFiles,
    uploadMaxBytes: config.uploadMaxBytes,
    scansPerHour: 30,
    aiAvailable: false,
  };
  worker = createScanWorker({
    redisUrl: config.redisUrl,
    queueName: config.queueName,
    prefix: TEST_PREFIX,
    concurrency: 2,
    deps: { db, verifier: null, maxAiCalls: 0, onScanFinished: (id) => enqueueCommentIfGithub(db, queue, id) },
    github: githubDeps,
  });
  owner = await signup(app);
  other = await signup(app);
  fake.addInstallation(INSTALLATION_ID, 'kim', [REPO, OTHER_REPO]);
});

afterAll(async () => {
  await worker?.close();
  await app?.close();
  await queue?.close();
  if (config) await obliterateQueue(config);
  await db?.end();
  await fake?.stop();
});

// ── 도우미 ─────────────────────────────────────────────────

const signBody = (body: string, secret = SECRET) => `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`;

async function deliver(
  event: string,
  payload: unknown,
  options: { deliveryId?: string; signature?: string | null; body?: string } = {},
) {
  const body = options.body ?? JSON.stringify(payload);
  const deliveryId = options.deliveryId ?? randomUUID();
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    'x-github-event': event,
    'x-github-delivery': deliveryId,
  };
  const signature = options.signature === undefined ? signBody(body) : options.signature;
  if (signature !== null) headers['x-hub-signature-256'] = signature;
  const res = await app.inject({ method: 'POST', url: '/api/v1/webhooks/github', headers, payload: body });
  return { res, deliveryId };
}

function pullRequestPayload(
  action: string,
  number: number,
  headSha: string,
  options: { installationId?: number; repo?: { id: number; fullName: string }; fork?: boolean } = {},
) {
  const repo = options.repo ?? REPO;
  const [login, name] = repo.fullName.split('/');
  return {
    action,
    number,
    installation: { id: options.installationId ?? INSTALLATION_ID },
    repository: { id: repo.id, name, full_name: repo.fullName, owner: { login } },
    pull_request: {
      number,
      title: '기능 추가',
      html_url: `https://github.test/${repo.fullName}/pull/${number}`,
      head: { sha: headSha, repo: { full_name: options.fork ? `attacker/${name}` : repo.fullName } },
    },
  };
}

async function waitFor<T>(check: () => T | Promise<T>, label: string, timeoutMs = 20_000): Promise<NonNullable<T>> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = await check();
    if (value) return value as NonNullable<T>;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`${label}: ${timeoutMs}ms 안에 끝나지 않았습니다`);
}

interface EventRow {
  status: string;
  note: string | null;
  scan_id: number | null;
  run: number;
}

const eventRow = async (deliveryId: string) =>
  (
    await db.query<EventRow>('SELECT status, note, scan_id, run FROM webhook_events WHERE delivery_id = $1', [
      deliveryId,
    ])
  ).rows[0];

/** 워커가 전달을 처리할 때까지 (QUEUED → PROCESSED·IGNORED·FAILED) */
const processed = (deliveryId: string) =>
  waitFor(async () => {
    const row = await eventRow(deliveryId);
    return row && row.status !== 'QUEUED' ? row : undefined;
  }, `전달 ${deliveryId} 처리`);

const scanCount = async () => (await db.query<{ n: number }>('SELECT COUNT(*)::int AS n FROM scans')).rows[0]?.n;

async function linkInstallation(user: TestUser, installationId: number) {
  const issued = await app.inject({ method: 'POST', url: '/api/v1/github/link-state', headers: auth(user) });
  expect(issued.statusCode).toBe(201);
  const installUrl = new URL(issued.json().data.installUrl);
  expect(`${installUrl.origin}${installUrl.pathname}`).toBe(`https://github.test/apps/${fake.slug}/installations/new`);
  const state = installUrl.searchParams.get('state') as string;
  const res = await app.inject({
    method: 'POST',
    url: '/api/v1/github/installations',
    headers: auth(user),
    payload: { installationId, state },
  });
  return { res, state };
}

// ── 끝나는 기준 3: 서명·중복 ─────────────────────────────────

describe('Webhook 서명 검증과 중복 처리', () => {
  it('서명이 없거나 틀리면 401 이고 아무것도 기록하지 않는다', async () => {
    const payload = { action: 'created', installation: { id: 1 } };
    const body = JSON.stringify(payload);
    const attempts = [
      await deliver('installation', payload, { signature: null }),
      await deliver('installation', payload, { signature: 'sha256=deadbeef' }),
      await deliver('installation', payload, { signature: signBody(body, 'another-secret-0123456789') }),
      await deliver('installation', payload, { signature: signBody(body).replace('sha256=', 'sha1=') }),
      // 서명한 뒤 본문을 바꾼 경우
      await deliver('installation', payload, { signature: signBody(body), body: body.replace('created', 'deleted') }),
    ];
    for (const { res } of attempts) {
      expect(res.statusCode).toBe(401);
      expect(res.json().error.code).toBe('UNAUTHORIZED');
    }
    const { rows } = await db.query<{ n: number }>('SELECT COUNT(*)::int AS n FROM webhook_events');
    expect(rows[0]?.n).toBe(0);
  });

  it('같은 Delivery ID 는 한 번만 처리한다 (처음 202, 중복은 200)', async () => {
    const payload = { action: 'created', installation: { id: 999, account: { login: 'someone' } } };
    const first = await deliver('installation', payload);
    expect(first.res.statusCode).toBe(202);
    expect(first.res.json().data).toEqual({ deliveryId: first.deliveryId, status: 'QUEUED' });

    const again = await deliver('installation', payload, { deliveryId: first.deliveryId });
    expect(again.res.statusCode).toBe(200);
    expect(again.res.json().data).toEqual({ deliveryId: first.deliveryId, status: 'DUPLICATE' });

    expect(await processed(first.deliveryId)).toMatchObject({ status: 'PROCESSED', run: 1 });
    const afterDone = await deliver('installation', payload, { deliveryId: first.deliveryId });
    expect(afterDone.res.json().data.status).toBe('DUPLICATE');
    const { rows } = await db.query<{ n: number }>(
      'SELECT COUNT(*)::int AS n FROM webhook_events WHERE delivery_id = $1',
      [first.deliveryId],
    );
    expect(rows[0]?.n).toBe(1);
  });

  it('ping 과 처리하지 않는 이벤트·동작은 200 으로 받고 큐에 넣지 않는다', async () => {
    const ping = await deliver('ping', { zen: 'Keep it logically awesome.', hook_id: 1 });
    expect(ping.res.statusCode).toBe(200);
    expect(ping.res.json().data.status).toBe('PONG');
    const push = await deliver('push', { ref: 'refs/heads/main' });
    const closed = await deliver('pull_request', pullRequestPayload('closed', 1, sha(1)));
    for (const { res, deliveryId } of [push, closed]) {
      expect(res.statusCode).toBe(200);
      expect(res.json().data.status).toBe('IGNORED');
      expect(await eventRow(deliveryId)).toBeUndefined();
    }
  });

  it('서명이 맞아도 형식이 틀린 본문은 400', async () => {
    const notJson = await deliver('pull_request', null, { body: '{"action":' });
    expect(notJson.res.statusCode).toBe(400);
    const broken = await deliver('pull_request', { action: 'opened', installation: { id: 1 } });
    expect(broken.res.statusCode).toBe(400);
  });

  it('처리에 실패(FAILED)한 전달은 GitHub 에서 재전송하면 다시 처리한다', async () => {
    const deliveryId = randomUUID();
    await db.query(
      `INSERT INTO webhook_events (delivery_id, event, action, installation_id, payload, status)
       VALUES ($1, 'installation', 'suspend', 998, '{}', 'FAILED')`,
      [deliveryId],
    );
    const redelivered = await deliver('installation', { action: 'suspend', installation: { id: 998 } }, { deliveryId });
    expect(redelivered.res.statusCode).toBe(202);
    expect(await processed(deliveryId)).toMatchObject({ status: 'PROCESSED', run: 2 });
  });
});

// ── 설치 연결 ──────────────────────────────────────────────

describe('설치 연결 (Setup URL)', () => {
  it('state 가 없거나 틀리거나 남의 것이면 연결하지 않는다', async () => {
    const noState = await app.inject({
      method: 'POST',
      url: '/api/v1/github/installations',
      headers: auth(owner),
      payload: { installationId: INSTALLATION_ID },
    });
    expect(noState.statusCode).toBe(400);
    const wrong = await app.inject({
      method: 'POST',
      url: '/api/v1/github/installations',
      headers: auth(owner),
      payload: { installationId: INSTALLATION_ID, state: 'x'.repeat(43) },
    });
    expect(wrong.statusCode).toBe(400);
    // 다른 사용자가 발급받은 state 를 가져다 쓰는 경우
    const issued = await app.inject({ method: 'POST', url: '/api/v1/github/link-state', headers: auth(other) });
    const othersState = new URL(issued.json().data.installUrl).searchParams.get('state');
    const stolen = await app.inject({
      method: 'POST',
      url: '/api/v1/github/installations',
      headers: auth(owner),
      payload: { installationId: INSTALLATION_ID, state: othersState },
    });
    expect(stolen.statusCode).toBe(400);
    const unauthenticated = await app.inject({ method: 'POST', url: '/api/v1/github/link-state' });
    expect(unauthenticated.statusCode).toBe(401);
  });

  it('GitHub 에 없는 설치는 404', async () => {
    const { res } = await linkInstallation(owner, 424);
    expect(res.statusCode).toBe(404);
  });

  it('연결 버튼을 누르기 전부터 있던 설치는 연결하지 않는다 (installation_id 위조 방지)', async () => {
    fake.addInstallation(5002, 'victim', [{ id: 7100, fullName: 'victim/app', private: true }], {
      changedAt: new Date(Date.now() - 60 * 60_000),
    });
    const { res } = await linkInstallation(other, 5002);
    expect(res.statusCode).toBe(409);
  });

  it('state 를 검증하고 GitHub 에서 확인한 설치를 연결한다 (state 는 한 번만)', async () => {
    const { res, state } = await linkInstallation(owner, INSTALLATION_ID);
    expect(res.statusCode).toBe(201);
    expect(res.json().data).toMatchObject({
      installationId: INSTALLATION_ID,
      account: { login: 'kim', type: 'User' },
      aiAnalysis: true,
      dependencyCheck: true,
      suspended: false,
      manageUrl: `https://github.test/settings/installations/${INSTALLATION_ID}`,
    });
    const reuse = await app.inject({
      method: 'POST',
      url: '/api/v1/github/installations',
      headers: auth(owner),
      payload: { installationId: INSTALLATION_ID, state },
    });
    expect(reuse.statusCode).toBe(400);

    const list = await app.inject({ method: 'GET', url: '/api/v1/github/installations', headers: auth(owner) });
    expect(list.statusCode).toBe(200);
    const data = list.json().data;
    expect(data.enabled).toBe(true);
    expect(data.appUrl).toBe(`https://github.test/apps/${fake.slug}`);
    expect(data.installations).toHaveLength(1);
    expect(data.installations[0].repositories.total).toBe(2);
    expect(data.installations[0].repositories.items.map((r: { fullName: string }) => r.fullName)).toEqual([
      'kim/demo',
      'kim/other',
    ]);
    const othersList = await app.inject({ method: 'GET', url: '/api/v1/github/installations', headers: auth(other) });
    expect(othersList.json().data.installations).toEqual([]);
  });

  it('이미 다른 계정에 연결된 설치는 409', async () => {
    const { res } = await linkInstallation(other, INSTALLATION_ID);
    expect(res.statusCode).toBe(409);
  });

  it('설치별 PR 스캔 설정은 연결한 사용자만 바꿀 수 있다', async () => {
    const url = `/api/v1/github/installations/${INSTALLATION_ID}`;
    const changed = await app.inject({ method: 'PATCH', url, headers: auth(owner), payload: { aiAnalysis: false } });
    expect(changed.statusCode).toBe(200);
    expect(changed.json().data).toMatchObject({ aiAnalysis: false, dependencyCheck: true });
    const byOther = await app.inject({ method: 'PATCH', url, headers: auth(other), payload: { aiAnalysis: true } });
    expect(byOther.statusCode).toBe(404);
    await app.inject({ method: 'PATCH', url, headers: auth(owner), payload: { aiAnalysis: true } });
  });
});

// ── 끝나는 기준 1·2·4: PR 스캔과 코멘트 ─────────────────────

describe('PR 스캔과 코멘트', () => {
  let firstScanId: number;

  it('연결되지 않은 설치의 PR 은 내려받지도 스캔하지도 않는다 (기록만)', async () => {
    const stranger = { id: 7200, fullName: 'stranger/repo', private: false };
    fake.addInstallation(5003, 'stranger', [stranger]);
    fake.setPullFiles(stranger.fullName, 1, [{ filename: 'a.js', content: VULNERABLE }]);
    const before = fake.requests.length;
    const { res, deliveryId } = await deliver(
      'pull_request',
      pullRequestPayload('opened', 1, sha(1), { installationId: 5003, repo: stranger }),
    );
    expect(res.statusCode).toBe(202);
    expect(await processed(deliveryId)).toMatchObject({
      status: 'IGNORED',
      note: 'VibeSec 사용자에 연결되지 않은 설치',
      scan_id: null,
    });
    expect(fake.requests.slice(before)).toEqual([]);
    expect(await scanCount()).toBe(0);
  });

  it('PR 이 열리면 바뀐 파일만 내려받아 스캔하고 결과 요약 코멘트를 단다 (포크 PR 포함)', async () => {
    fake.setPullFiles(REPO.fullName, 3, [
      { filename: 'src/routes/users.js', content: VULNERABLE },
      { filename: 'src/old.js', status: 'removed' },
      { filename: 'docs/README.md', content: '# 문서' },
      { filename: 'public/bundle.js', content: `// ${'x'.repeat(600 * 1024)}` },
    ]);
    const head = sha(3);
    const before = fake.requests.length;
    const { res, deliveryId } = await deliver('pull_request', pullRequestPayload('opened', 3, head, { fork: true }));
    expect(res.statusCode).toBe(202);
    const row = await processed(deliveryId);
    expect(row.status).toBe('PROCESSED');
    firstScanId = row.scan_id as number;

    const comment = await waitFor(() => fake.commentsOn(REPO.fullName, 3)[0], 'PR 코멘트');
    expect(comment.body).toContain(COMMENT_MARKER);
    expect(comment.body).toMatch(/\*\*보안 점수 \d+점 \(.+\)\*\*/);
    expect(comment.body).toContain('| Critical | High | Medium | Low |');
    expect(comment.body).toContain('SQL Injection (VS-SQLI)');
    expect(comment.body).toContain('`src/routes/users.js:4`');
    expect(comment.body).toContain(`[VibeSec 에서 결과 보기](https://vibesec.test/scans/${firstScanId})`);
    expect(comment.body).toContain(`\`${head.slice(0, 7)}\``);
    expect(comment.body).toContain('바뀐 파일 3개 중 1개를 분석');
    expect(comment.body).not.toContain('req.query.name'); // 코드는 코멘트에 넣지 않는다

    // 연결한 사용자의 스캔, 저장소 이름의 프로젝트
    const scan = await app.inject({ method: 'GET', url: `/api/v1/scans/${firstScanId}`, headers: auth(owner) });
    expect(scan.statusCode).toBe(200);
    expect(scan.json().data).toMatchObject({ status: 'COMPLETED', project: { name: 'kim/demo' } });
    expect(scan.json().data.counts.critical).toBeGreaterThanOrEqual(1);
    // 결과 화면의 "PR 로 돌아가기": Webhook 으로 받아 저장한 PR 번호·저장소·주소 (상세·목록 모두)
    const pullRequest = { number: 3, repository: 'kim/demo', url: 'https://github.test/kim/demo/pull/3' };
    expect(scan.json().data.pullRequest).toEqual(pullRequest);
    const list = await app.inject({ method: 'GET', url: '/api/v1/scans', headers: auth(owner) });
    expect(list.json().data.find((s: { id: number }) => s.id === firstScanId)?.pullRequest).toEqual(pullRequest);
    // 삭제된 파일은 빼고, 지원하지 않는 형식·512KB 넘는 파일은 업로드와 같은 이유로 건너뛴다
    const files = await app.inject({ method: 'GET', url: `/api/v1/scans/${firstScanId}/files`, headers: auth(owner) });
    expect(
      files
        .json()
        .data.map((f: { path: string; status: string; skipReason: string | null }) => [f.path, f.status, f.skipReason]),
    ).toEqual([
      ['docs/README.md', 'SKIPPED', '지원하지 않는 파일 형식'],
      ['public/bundle.js', 'SKIPPED', '파일이 너무 큽니다 (최대 512KB)'],
      ['src/routes/users.js', 'ANALYZED', null],
    ]);

    // GitHub API: 버전 헤더, 지원 형식만 내려받기 (README 는 받지 않음)
    const calls = fake.requests.slice(before);
    expect(calls.every((r) => r.apiVersion === '2026-03-10')).toBe(true);
    const readmeSha = createHash('sha1').update('# 문서').digest('hex');
    expect(calls.some((r) => r.path.endsWith(readmeSha))).toBe(false);
    expect(calls.filter((r) => r.path.includes('/git/blobs/'))).toHaveLength(2);
  });

  it('결과 화면은 설치를 연결한 사용자만 볼 수 있다 (다른 사용자는 404)', async () => {
    const url = `/api/v1/scans/${firstScanId}`;
    expect((await app.inject({ method: 'GET', url, headers: auth(owner) })).statusCode).toBe(200);
    const othersScan = await app.inject({ method: 'GET', url, headers: auth(other) });
    expect(othersScan.statusCode).toBe(404);
    const othersVulns = await app.inject({ method: 'GET', url: `${url}/vulnerabilities`, headers: auth(other) });
    expect(othersVulns.statusCode).toBe(404);
    const anonymous = await app.inject({ method: 'GET', url });
    expect(anonymous.statusCode).toBe(401);
    // PR 주소·저장소 이름은 다른 사용자의 응답(상세·목록·SSE)과 비로그인 응답 어디에도 나오지 않는다
    const othersList = await app.inject({ method: 'GET', url: '/api/v1/scans', headers: auth(other) });
    expect(othersList.json().meta.total).toBe(0);
    const othersEvents = await app.inject({ method: 'GET', url: `${url}/events`, headers: auth(other) });
    expect(othersEvents.statusCode).toBe(404);
    for (const res of [othersScan, othersVulns, anonymous, othersList, othersEvents]) {
      expect(res.body).not.toContain('github.test');
      expect(res.body).not.toContain('kim/demo');
    }
  });

  it('같은 PR 에 커밋을 추가하면 새 코멘트를 달지 않고 기존 코멘트를 갱신한다', async () => {
    fake.setPullFiles(REPO.fullName, 3, [{ filename: 'src/routes/users.js', content: SAFE }]);
    const head = sha(0x33);
    const { res, deliveryId } = await deliver('pull_request', pullRequestPayload('synchronize', 3, head));
    expect(res.statusCode).toBe(202);
    const row = await processed(deliveryId);
    expect(row.status).toBe('PROCESSED');
    expect(row.scan_id).not.toBe(firstScanId);

    await waitFor(() => fake.commentsOn(REPO.fullName, 3)[0]?.body.includes(head.slice(0, 7)), '코멘트 갱신');
    const comments = fake.commentsOn(REPO.fullName, 3);
    expect(comments).toHaveLength(1);
    expect(comments[0]?.body).toContain('발견된 취약점이 없습니다');
    expect(fake.count('POST', /\/issues\/3\/comments$/)).toBe(1);
    expect(fake.count('PATCH', /\/issues\/comments\/\d+$/)).toBeGreaterThanOrEqual(1);

    // 같은 저장소 프로젝트의 점수 추이에 두 스캔이 쌓인다
    const projects = await app.inject({ method: 'GET', url: '/api/v1/projects', headers: auth(owner) });
    const project = projects.json().data.find((p: { name: string }) => p.name === 'kim/demo');
    expect(project).toMatchObject({ scanCount: 2, latestScore: 100 });
  });

  it('이전 커밋의 스캔이 늦게 끝나도 새 커밋의 코멘트를 덮어쓰지 않는다', async () => {
    expect(await publishScanComment(firstScanId, githubDeps)).toBe('SUPERSEDED');
    expect(fake.commentsOn(REPO.fullName, 3)[0]?.body).toContain('발견된 취약점이 없습니다');
  });

  it('코멘트 ID 를 잃어도 숨은 표식으로 내 코멘트를 찾아 갱신한다 (사람 코멘트는 건드리지 않음)', async () => {
    await db.query('UPDATE github_pull_requests SET comment_id = NULL');
    const humanBody = `${COMMENT_MARKER} 사람이 붙여 넣은 표식`;
    fake.comments.unshift({ id: 1, repo: REPO.fullName, number: 3, body: humanBody, login: 'kim', appId: null });
    fake.setPullFiles(REPO.fullName, 3, [{ filename: 'src/routes/users.js', content: VULNERABLE }]);
    const head = sha(0x333);
    const { deliveryId } = await deliver('pull_request', pullRequestPayload('synchronize', 3, head));
    await processed(deliveryId);

    await waitFor(
      () =>
        fake
          .commentsOn(REPO.fullName, 3)
          .find((c) => c.appId)
          ?.body.includes(head.slice(0, 7)),
      '표식으로 찾은 코멘트 갱신',
    );
    expect(fake.commentsOn(REPO.fullName, 3).filter((c) => c.appId)).toHaveLength(1);
    expect(fake.comments.find((c) => c.id === 1)?.body).toBe(humanBody);
  });

  it('다시 열린 PR 의 같은 커밋은 다시 스캔하지 않는다', async () => {
    const before = await scanCount();
    const { deliveryId } = await deliver('pull_request', pullRequestPayload('reopened', 3, sha(0x333)));
    expect(await processed(deliveryId)).toMatchObject({ status: 'PROCESSED', note: '같은 커밋의 스캔 재사용' });
    expect(await scanCount()).toBe(before);
  });

  it('분석할 파일이 없는 PR 은 스캔하지 않고 그 사실을 코멘트로 남긴다', async () => {
    fake.setPullFiles(REPO.fullName, 4, [{ filename: 'docs/guide.md', content: '# 안내' }]);
    const { deliveryId } = await deliver('pull_request', pullRequestPayload('opened', 4, sha(4)));
    expect(await processed(deliveryId)).toMatchObject({ status: 'PROCESSED', note: '분석할 파일 없음', scan_id: null });
    expect(fake.commentsOn(REPO.fullName, 4)[0]?.body).toContain('분석하는 파일');
  });

  it('시간당 PR 스캔 한도를 넘으면 스캔하지 않고 PR 에 알린다', async () => {
    githubDeps.scansPerHour = 1;
    try {
      fake.setPullFiles(REPO.fullName, 5, [{ filename: 'a.js', content: VULNERABLE }]);
      const { deliveryId } = await deliver('pull_request', pullRequestPayload('opened', 5, sha(5)));
      expect(await processed(deliveryId)).toMatchObject({ status: 'IGNORED', note: '시간당 PR 스캔 한도 초과' });
      expect(fake.commentsOn(REPO.fullName, 5)[0]?.body).toContain('시간당 PR 스캔 한도(1회)');
    } finally {
      githubDeps.scansPerHour = 30;
    }
  });

  it('App 설치를 지우면(installation.deleted) 연결이 풀리고 이후 PR 은 스캔하지 않는다', async () => {
    const { deliveryId } = await deliver('installation', {
      action: 'deleted',
      installation: { id: INSTALLATION_ID, account: { login: 'kim' } },
    });
    expect(await processed(deliveryId)).toMatchObject({ status: 'PROCESSED', note: 'App 설치 삭제 — 연결 해제' });
    const list = await app.inject({ method: 'GET', url: '/api/v1/github/installations', headers: auth(owner) });
    expect(list.json().data.installations).toEqual([]);

    const pr = await deliver('pull_request', pullRequestPayload('opened', 6, sha(6)));
    expect(await processed(pr.deliveryId)).toMatchObject({ status: 'IGNORED' });
    // 지난 스캔 결과는 사용자에게 그대로 남는다
    const scan = await app.inject({ method: 'GET', url: `/api/v1/scans/${firstScanId}`, headers: auth(owner) });
    expect(scan.statusCode).toBe(200);
  });
});

// ── 단위: 서명·이벤트 해석·코멘트·설정 ───────────────────────

describe('Webhook 서명·이벤트 해석', () => {
  const body = Buffer.from('{"action":"opened"}');

  it('같은 비밀 값으로 만든 sha256 서명만 통과한다', () => {
    expect(verifySignature(SECRET, body, signBody(body.toString()))).toBe(true);
    expect(verifySignature(SECRET, body, undefined)).toBe(false);
    expect(verifySignature(SECRET, body, 'sha256=')).toBe(false);
    expect(verifySignature(SECRET, body, 'sha256=zz')).toBe(false);
    expect(verifySignature(SECRET, body, signBody(body.toString()).replace('sha256=', 'SHA256='))).toBe(false);
    expect(verifySignature('other-secret-0123456789', body, signBody(body.toString()))).toBe(false);
  });

  it('PR 열림·커밋 추가·다시 열림만 고르고, 필요한 필드만 남긴다', () => {
    const parsed = parseWebhook('pull_request', pullRequestPayload('synchronize', 9, sha(9), { fork: true }));
    expect(parsed).toEqual({
      event: 'pull_request',
      action: 'synchronize',
      installationId: INSTALLATION_ID,
      data: {
        repo: { id: REPO.id, owner: 'kim', name: 'demo', fullName: 'kim/demo' },
        number: 9,
        headSha: sha(9),
        prUrl: 'https://github.test/kim/demo/pull/9',
        fromFork: true,
      },
    });
    expect(parseWebhook('pull_request', pullRequestPayload('edited', 9, sha(9)))).toBeNull();
    expect(parseWebhook('issues', { action: 'opened' })).toBeNull();
    expect(() => parseWebhook('pull_request', { action: 'opened', installation: { id: 1 } })).toThrow(
      InvalidWebhookError,
    );
  });
});

describe('PR 코멘트 본문', () => {
  const base = {
    status: 'COMPLETED' as const,
    score: 85,
    counts: { critical: 1, high: 0, medium: 1, low: 0 },
    headSha: sha(1),
    analyzedFiles: 2,
    changedFiles: 3,
    truncated: false,
    maxFiles: 300,
    resultUrl: 'https://vibesec.test/scans/1',
    aiEnabled: true,
  };

  it('포크 PR 이 정한 파일 경로의 백틱·줄바꿈이 Markdown 을 깨지 않게 한다', () => {
    const body = renderScanComment({
      ...base,
      top: [{ ruleCode: 'VS-SQLI', severity: 'CRITICAL', path: 'a`b\n## 가짜 제목 @kim.js', line: 3 }],
    });
    expect(body).toContain("`a'b'## 가짜 제목 @kim.js:3`");
    expect(body.split('\n').some((line) => line.startsWith('## 가짜'))).toBe(false);
    expect(inlineCode('x'.repeat(300)).length).toBeLessThanOrEqual(122);
  });

  it('변경 파일이 많아 잘렸으면 알리고, 실패한 스캔은 오류 안내와 링크만 남긴다', () => {
    expect(renderScanComment({ ...base, truncated: true, top: [] })).toContain('처음 300개만 확인');
    const failed = renderScanComment({ ...base, status: 'FAILED', score: null, top: [] });
    expect(failed).toContain(COMMENT_MARKER);
    expect(failed).toContain('분석 중 오류');
    expect(failed).toContain('https://vibesec.test/scans/1');
    expect(failed).not.toContain('보안 점수');
  });
});

describe('GitHub App 설정과 App JWT', () => {
  const env = { DATABASE_URL: 'postgres://x', REDIS_URL: 'redis://x', JWT_SECRET: 'j'.repeat(32) };

  it('넷 다 비우면 연동을 끄고, 일부만 있으면 빠진 이름만 알려 준다 (값은 드러내지 않음)', () => {
    expect(loadConfig({ ...env, GITHUB_APP_ID: '' }).github).toBeNull();
    const secret = 'super-secret-webhook-value-123';
    expect(() => loadConfig({ ...env, GITHUB_APP_ID: '1', GITHUB_WEBHOOK_SECRET: secret })).toThrow(
      /GITHUB_APP_SLUG, GITHUB_APP_PRIVATE_KEY_BASE64/,
    );
    try {
      loadConfig({ ...env, GITHUB_APP_ID: '1', GITHUB_WEBHOOK_SECRET: secret });
    } catch (error) {
      expect(String(error)).not.toContain(secret);
    }
  });

  it('base64 한 줄로 넣은 private key 를 읽고, 잘못된 값은 값 없이 오류를 낸다', () => {
    const github = loadConfig({
      ...env,
      GITHUB_APP_ID: fake.appId,
      GITHUB_APP_SLUG: fake.slug,
      GITHUB_APP_PRIVATE_KEY_BASE64: fake.privateKeyBase64(),
      GITHUB_WEBHOOK_SECRET: SECRET,
    }).github;
    expect(github?.privateKey.asymmetricKeyType).toBe('rsa');
    const broken = Buffer.from('-----BEGIN RSA PRIVATE KEY-----\nnot-a-key\n-----END RSA PRIVATE KEY-----').toString(
      'base64',
    );
    expect(() =>
      loadConfig({
        ...env,
        GITHUB_APP_ID: '1',
        GITHUB_APP_SLUG: 'x',
        GITHUB_APP_PRIVATE_KEY_BASE64: broken,
        GITHUB_WEBHOOK_SECRET: SECRET,
      }),
    ).toThrow(/GITHUB_APP_PRIVATE_KEY_BASE64 를 읽을 수 없습니다/);
  });

  it('App JWT 는 RS256·발급자=App ID·발급 60초 전·10분 안에 만료', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const client = new GitHubClient({ apiUrl: 'http://127.0.0.1:9', appId: '77', privateKey });
    const jwt = await client.appJwt();
    const { payload, protectedHeader } = await jwtVerify(jwt, publicKey, { issuer: '77' });
    const now = Math.floor(Date.now() / 1000);
    expect(protectedHeader.alg).toBe('RS256');
    expect(payload.iat).toBeLessThanOrEqual(now - 59);
    expect((payload.exp as number) - now).toBeLessThanOrEqual(600);
    expect(await client.appJwt()).toBe(jwt); // 만료 전에는 재사용
  });
});
