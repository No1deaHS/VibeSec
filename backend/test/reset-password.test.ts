/**
 * 관리자용 비밀번호 초기화(src/admin/reset-password.ts): 계정을 잃은 사용자에게 관리자가 임시 비밀번호를 만들어 준다.
 * 초기화 뒤 임시 비밀번호로 로그인되고, 예전 비밀번호와 그 계정의 모든 Refresh Token 은 무효여야 한다.
 */
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  AccountNotFoundError,
  generateTemporaryPassword,
  resetPassword,
  runResetPasswordCli,
} from '../src/admin/reset-password.js';
import { buildApp } from '../src/app.js';
import type { Config } from '../src/config.js';
import type { Db } from '../src/db/pool.js';
import type { ScanQueue } from '../src/pipeline/queue.js';
import { createTestDb, resetDb, testConfig } from './helpers.js';

const idleQueue: ScanQueue = {
  enqueue: async () => undefined,
  enqueueSuggestion: async () => undefined,
  enqueueGithubEvent: async () => undefined,
  enqueueGithubComment: async () => undefined,
  close: async () => undefined,
};

const EMAIL = 'Reset.Me@Example.com';
const PASSWORD = 'original-pass-9';

let config: Config;
let db: Db;
let app: FastifyInstance;

const login = (email: string, password: string) =>
  app.inject({ method: 'POST', url: '/api/v1/auth/login', payload: { email, password } });
const refresh = (token: string) =>
  app.inject({ method: 'POST', url: '/api/v1/auth/refresh', cookies: { vibesec_rt: token } });
const refreshCookie = (res: LightMyRequestResponse) =>
  res.cookies.find((c) => c.name === 'vibesec_rt')?.value as string;

async function signupAndLoginTwice() {
  const signup = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/signup',
    payload: { email: EMAIL, password: PASSWORD },
  });
  expect(signup.statusCode).toBe(201);
  const otherDevice = await login(EMAIL, PASSWORD);
  expect(otherDevice.statusCode).toBe(200);
  return [refreshCookie(signup), refreshCookie(otherDevice)];
}

beforeAll(async () => {
  config = testConfig();
  db = await createTestDb(config);
  app = await buildApp({ config, db, queue: idleQueue });
});

beforeEach(async () => {
  await resetDb(db);
});

afterAll(async () => {
  await app?.close();
  await db?.end();
});

describe('관리자 비밀번호 초기화', () => {
  it('임시 비밀번호로 로그인되고, 예전 비밀번호와 그 계정의 모든 Refresh Token 은 무효가 된다', async () => {
    const tokens = await signupAndLoginTwice();
    expect(tokens.every(Boolean)).toBe(true);

    // 로그인과 같은 기준: 대소문자·앞뒤 공백 무시
    const result = await resetPassword(db, '  RESET.me@example.COM ');
    expect(result.revokedTokens).toBe(2);

    expect((await login(EMAIL, PASSWORD)).statusCode).toBe(401);
    expect((await login(EMAIL, result.temporaryPassword)).statusCode).toBe(200);
    for (const token of tokens) expect((await refresh(token)).statusCode).toBe(401);

    // DB 에는 scrypt 해시만 있고 임시 비밀번호 평문은 남지 않는다
    const { rows } = await db.query<{ password_hash: string }>(
      'SELECT password_hash FROM users WHERE lower(email) = lower($1)',
      [EMAIL],
    );
    expect(rows[0]?.password_hash).toMatch(/^scrypt\$/);
    expect(rows[0]?.password_hash).not.toContain(result.temporaryPassword);
  });

  it('없는 계정이면 아무것도 바꾸지 않고 AccountNotFoundError', async () => {
    await signupAndLoginTwice();
    await expect(resetPassword(db, 'nobody@example.com')).rejects.toBeInstanceOf(AccountNotFoundError);
    expect((await login(EMAIL, PASSWORD)).statusCode).toBe(200);
  });

  it('임시 비밀번호는 매번 다른 24자 무작위 값이라 가입 규칙(8~128자)을 만족한다', () => {
    const values = new Set(Array.from({ length: 50 }, generateTemporaryPassword));
    expect(values.size).toBe(50);
    for (const value of values) expect(value).toMatch(/^[A-Za-z0-9_-]{24}$/);
  });

  it('HTTP 라우트로는 노출하지 않는다 (명령줄 전용)', () => {
    expect(app.printRoutes()).not.toMatch(/reset|password/i);
  });
});

describe('명령줄 실행', () => {
  const run = async (args: string[]) => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await runResetPasswordCli(args, {
      databaseUrl: config.databaseUrl,
      out: (line) => out.push(line),
      err: (line) => err.push(line),
    });
    return { code, out, err };
  };

  it('성공하면 종료 코드 0, 임시 비밀번호는 출력에 한 번만 나오고 그 값으로 로그인된다', async () => {
    await signupAndLoginTwice();
    const { code, out, err } = await run([EMAIL]);
    expect(code).toBe(0);
    expect(err).toEqual([]);
    const password = out.join('\n').match(/임시 비밀번호[^:]*: (\S+)/)?.[1] as string;
    expect(password).toMatch(/^[A-Za-z0-9_-]{24}$/);
    expect([...out, ...err].filter((line) => line.includes(password))).toHaveLength(1);
    expect((await login(EMAIL, password)).statusCode).toBe(200);
  });

  it('계정이 없으면 종료 코드 1 (임시 비밀번호를 출력하지 않음)', async () => {
    const { code, out, err } = await run(['nobody@example.com']);
    expect(code).toBe(1);
    expect(out).toEqual([]);
    expect(err.join('\n')).toContain('계정이 없습니다');
  });

  it.each([
    [[]],
    [['a@example.com', 'b@example.com']],
    [['not-an-email']],
  ])('인자가 틀리면(%j) DB 에 연결하지 않고 종료 코드 2', async (args) => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await runResetPasswordCli(args, {
      databaseUrl: 'postgres://unused@127.0.0.1:1/none_test',
      out: (line) => out.push(line),
      err: (line) => err.push(line),
    });
    expect(code).toBe(2);
    expect(out).toEqual([]);
    expect(err.join('\n')).toContain('사용법');
  });
});
