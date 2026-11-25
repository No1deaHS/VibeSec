import { randomUUID } from 'node:crypto';
import { Queue } from 'bullmq';
import type { FastifyInstance } from 'fastify';
import { type Config, loadConfig, loadDotEnv } from '../src/config.js';
import { migrate } from '../src/db/migrate.js';
import { createPool, type Db } from '../src/db/pool.js';
import type { AiCompletionRequest, AiModelClient } from '../src/pipeline/ai-verifier.js';
import { createRedis } from '../src/pipeline/queue.js';

loadDotEnv();

/** 테스트 큐는 별도 Redis 접두어를 써서 개발 큐와 섞이지 않게 한다. */
export const TEST_PREFIX = 'vibesec-test';

export function testConfig(overrides: Partial<Config> = {}): Config {
  const databaseUrl = process.env.TEST_DATABASE_URL;
  if (!databaseUrl) throw new Error('TEST_DATABASE_URL 환경 변수가 필요합니다 (.env.example 참고)');
  const base = loadConfig({ ...process.env, NODE_ENV: 'test', DATABASE_URL: databaseUrl });
  return {
    ...base,
    queueName: `scans-${randomUUID()}`,
    rateLimitMax: 10_000,
    authRateLimitMax: 10_000,
    scanRateLimitMax: 10_000,
    maxActiveScans: 100,
    ...overrides,
  };
}

/** 이름이 _test 로 끝나는 DB 에만 연결해 개발 데이터를 지우는 사고를 막는다. */
export async function createTestDb(config: Config): Promise<Db> {
  const db = createPool(config.databaseUrl);
  const { rows } = await db.query<{ name: string }>('SELECT current_database() AS name');
  const name = rows[0]?.name ?? '';
  if (!name.endsWith('_test')) {
    await db.end();
    throw new Error(`테스트 전용 DB 가 아닙니다: ${name}`);
  }
  await migrate(db);
  return db;
}

export async function resetDb(db: Db): Promise<void> {
  await db.query(
    `TRUNCATE users, projects, scans, scan_files, vulnerabilities, suggestions, refresh_tokens,
              webhook_events, github_installations, github_link_states, github_pull_requests, github_pull_scans
     RESTART IDENTITY CASCADE`,
  );
}

export async function obliterateQueue(config: Config): Promise<void> {
  const connection = createRedis(config.redisUrl);
  const queue = new Queue(config.queueName, { connection, prefix: TEST_PREFIX });
  await queue.obliterate({ force: true });
  await queue.close();
  await connection.quit();
}

/** 프롬프트를 보고 고정 응답을 돌려주는 가짜 AI */
export class FakeAiClient implements AiModelClient {
  readonly model = 'fake-model';
  readonly requests: AiCompletionRequest[] = [];

  constructor(private readonly respond: (request: AiCompletionRequest, call: number) => string | Promise<string>) {}

  async complete(request: AiCompletionRequest): Promise<string> {
    this.requests.push(request);
    return this.respond(request, this.requests.length);
  }
}

export const aiResponse = (value: {
  verdict: 'CONFIRMED' | 'REJECTED';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  explanation?: string;
  suggestedCode?: string;
}) => JSON.stringify({ explanation: '테스트 설명입니다.', suggestedCode: '', ...value });

export interface TestUser {
  id: number;
  email: string;
  password: string;
  token: string;
}

export async function signup(app: FastifyInstance, password = 'correct-horse-9'): Promise<TestUser> {
  const email = `user-${randomUUID()}@example.com`;
  const res = await app.inject({ method: 'POST', url: '/api/v1/auth/signup', payload: { email, password } });
  if (res.statusCode !== 201) throw new Error(`가입 실패: ${res.statusCode} ${res.body}`);
  const body = res.json();
  return { id: body.data.user.id, email, password, token: body.data.accessToken };
}

export const auth = (user: TestUser) => ({ authorization: `Bearer ${user.token}` });

export async function waitForScan(app: FastifyInstance, user: TestUser, scanId: number, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await app.inject({ method: 'GET', url: `/api/v1/scans/${scanId}`, headers: auth(user) });
    const scan = res.json().data;
    if (scan.status === 'COMPLETED' || scan.status === 'FAILED') return scan;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error(`스캔 ${scanId} 이(가) ${timeoutMs}ms 안에 끝나지 않았습니다`);
}
