/**
 * 보안 점검(자체 리뷰)에서 찾은 문제의 회귀 테스트.
 * 1) 프록시 뒤에서 모든 요청이 같은 IP 로 보여 로그인 제한이 전체 사용자에게 공유되던 문제
 * 2) X-Forwarded-For 를 바꿔 IP 제한을 우회해도 계정 단위 무차별 대입은 막히는지
 * 3) 사용자당 진행 중 스캔 수 상한 (저장 공간·AI 비용 남용 방지)
 * 4) 아주 긴 한 줄에서 시크릿 마스킹 정규식이 이차 시간으로 느려지던 문제 (ReDoS)
 */
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';
import type { Config } from '../src/config.js';
import type { Db } from '../src/db/pool.js';
import type { ScanQueue } from '../src/pipeline/queue.js';
import { maskSecrets } from '../src/scanner/secrets.js';
import { extractContext, extractSnippet } from '../src/scanner/snippet.js';
import { auth, createTestDb, resetDb, signup, testConfig } from './helpers.js';

/** 큐에 넣기만 하고 처리하지 않는 가짜 큐 (스캔이 QUEUED 로 남는다) */
const idleQueue: ScanQueue = {
  enqueue: async () => undefined,
  enqueueSuggestion: async () => undefined,
  enqueueGithubEvent: async () => undefined,
  enqueueGithubComment: async () => undefined,
  close: async () => undefined,
};

let config: Config;
let db: Db;
const apps: FastifyInstance[] = [];

async function appWith(overrides: Partial<Config>): Promise<FastifyInstance> {
  const app = await buildApp({ config: { ...config, ...overrides }, db, queue: idleQueue });
  apps.push(app);
  return app;
}

const login = (app: FastifyInstance, email: string, ip: string) =>
  app.inject({
    method: 'POST',
    url: '/api/v1/auth/login',
    headers: { 'x-forwarded-for': ip },
    payload: { email, password: 'wrong-pass-1' },
  });

beforeAll(async () => {
  config = testConfig();
  db = await createTestDb(config);
  await resetDb(db);
});

afterAll(async () => {
  for (const app of apps) await app.close();
  await db?.end();
});

describe('로그인 시도 제한', () => {
  it('프록시(loopback) 뒤의 서로 다른 사용자는 각자의 IP 로 제한된다', async () => {
    const app = await appWith({ authRateLimitMax: 3, trustProxy: 'loopback' });
    for (const ip of ['198.51.100.1', '198.51.100.2']) {
      for (let i = 0; i < 3; i++) {
        const res = await login(app, `user-${ip}-${i}@example.com`, ip);
        expect(res.statusCode, `${ip} #${i}`).toBe(401);
      }
    }
    const fourth = await login(app, 'another@example.com', '198.51.100.1');
    expect(fourth.statusCode).toBe(429);
  });

  it('IP 를 바꿔 가며 시도해도 같은 계정은 이메일 단위로 막힌다', async () => {
    const app = await appWith({ authRateLimitMax: 3, trustProxy: 'loopback' });
    const statuses: number[] = [];
    // 대소문자를 바꿔도 같은 계정으로 센다
    const variants = ['victim@example.com', 'Victim@Example.com', 'VICTIM@example.com', 'victim@EXAMPLE.COM'];
    for (const [i, email] of variants.entries()) {
      statuses.push((await login(app, email, `203.0.113.${i + 1}`)).statusCode);
    }
    expect(statuses).toEqual([401, 401, 401, 429]);
  });
});

describe('스캔 요청 남용 방지', () => {
  it('진행 중인 스캔이 상한에 도달하면 429', async () => {
    const app = await appWith({ maxActiveScans: 2 });
    const user = await signup(app);
    const upload = () =>
      app.inject({
        method: 'POST',
        url: '/api/v1/scans',
        headers: auth(user),
        payload: { name: 'x', files: [{ path: 'a.js', content: 'let a = 1;' }] },
      });
    expect((await upload()).statusCode).toBe(202);
    expect((await upload()).statusCode).toBe(202);
    const third = await upload();
    expect(third.statusCode).toBe(429);
    expect(third.json().error.code).toBe('RATE_LIMITED');
  });
});

describe('긴 한 줄 입력 (ReDoS 방지)', () => {
  it('30만 자 식별자도 마스킹이 빠르게 끝난다', () => {
    const long = `${'a'.repeat(300_000)} = 1`;
    const started = performance.now();
    maskSecrets(long);
    expect(performance.now() - started).toBeLessThan(1_000);
  });

  it('스니펫·문맥은 줄 길이를 잘라 저장한다', () => {
    const content = `const x = 1;\nconst data = "${'z'.repeat(100_000)}";\nfoo();`;
    expect(extractSnippet(content, 2, 2).length).toBeLessThanOrEqual(401);
    expect(extractContext(content, 2, 2).length).toBeLessThan(1_000);
  });
});
