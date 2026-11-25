import type { FastifyPluginAsync, FastifyReply, FastifyRequest } from 'fastify';
import type { Db } from '../db/pool.js';
import { AppError, conflict, unauthorized } from '../lib/errors.js';
import { errorResponses, ok, toIso } from '../lib/http.js';
import type { JwtService } from '../lib/jwt.js';
import { burnPasswordCheck, hashPassword, verifyPassword } from '../lib/password.js';
import type { RefreshTokenService } from '../lib/refresh-tokens.js';
import { bearerAuth } from '../plugins/auth.js';

export interface AuthRouteOptions {
  db: Db;
  jwt: JwtService;
  refreshTokens: RefreshTokenService;
  authRateLimitMax: number;
  /** HTTPS 에서만 쿠키를 보내도록 Secure 를 붙인다 (운영) */
  secureCookie: boolean;
}

/** Refresh Token 쿠키: JS 가 읽을 수 없고(httpOnly) 다른 사이트 요청에는 실리지 않으며(SameSite=Strict) 인증 경로에만 보낸다. */
export const REFRESH_COOKIE = 'vibesec_rt';
const REFRESH_COOKIE_PATH = '/api/v1/auth';

interface UserRow {
  id: number;
  email: string;
  created_at: Date;
}

const credentialsBody = {
  type: 'object',
  required: ['email', 'password'],
  additionalProperties: false,
  properties: {
    email: { type: 'string', format: 'email', maxLength: 255 },
    password: { type: 'string', minLength: 8, maxLength: 128 },
  },
} as const;

const userSchema = {
  type: 'object',
  required: ['id', 'email', 'createdAt'],
  properties: {
    id: { type: 'integer' },
    email: { type: 'string' },
    createdAt: { type: 'string', format: 'date-time' },
  },
} as const;

const tokenProperties = {
  accessToken: { type: 'string' },
  tokenType: { type: 'string', enum: ['Bearer'] },
  expiresIn: { type: 'integer', description: '만료까지 남은 초' },
} as const;

const toUser = (row: UserRow) => ({ id: row.id, email: row.email, createdAt: toIso(row.created_at) });

export const authRoutes: FastifyPluginAsync<AuthRouteOptions> = async (app, opts) => {
  const { db, jwt, refreshTokens, authRateLimitMax } = opts;
  const setRefreshCookie = (reply: FastifyReply, token: string) =>
    reply.setCookie(REFRESH_COOKIE, token, {
      httpOnly: true,
      sameSite: 'strict',
      secure: opts.secureCookie,
      path: REFRESH_COOKIE_PATH,
      maxAge: refreshTokens.ttlSeconds,
    });
  const clearRefreshCookie = (reply: FastifyReply) =>
    reply.clearCookie(REFRESH_COOKIE, { path: REFRESH_COOKIE_PATH, httpOnly: true, sameSite: 'strict' });

  // IP 당 제한 (라우트 설정) + 이메일 당 제한: X-Forwarded-For 를 바꿔 IP 를 속여도 한 계정을 무차별 대입할 수 없다.
  const rateLimit = { max: authRateLimitMax, timeWindow: '1 minute' };
  const checkEmailLimit = app.createRateLimit({
    max: authRateLimitMax,
    timeWindow: '1 minute',
    keyGenerator: (request) => {
      const body = request.body as { email?: unknown } | undefined;
      return `auth-email:${String(body?.email ?? '')
        .trim()
        .toLowerCase()}`;
    },
  });
  const enforceEmailLimit = async (request: FastifyRequest) => {
    const result = await checkEmailLimit(request);
    if (!result.isAllowed && result.isExceeded) {
      throw new AppError(429, 'RATE_LIMITED', '시도가 너무 많습니다. 잠시 후 다시 시도하세요.');
    }
  };
  const tokenFor = async (userId: number) => ({
    accessToken: await jwt.sign(userId),
    tokenType: 'Bearer' as const,
    expiresIn: jwt.expiresInSeconds,
  });

  app.post<{ Body: { email: string; password: string } }>(
    '/auth/signup',
    {
      config: { rateLimit },
      preHandler: enforceEmailLimit,
      schema: {
        tags: ['인증'],
        summary: '회원가입',
        description: '이메일·비밀번호로 가입하고 Access Token 을 발급한다.',
        body: credentialsBody,
        response: {
          201: {
            type: 'object',
            properties: {
              data: { type: 'object', properties: { user: userSchema, ...tokenProperties } },
            },
          },
          ...errorResponses(400, 409, 429),
        },
      },
    },
    async (request, reply) => {
      const email = request.body.email.trim().toLowerCase();
      const passwordHash = await hashPassword(request.body.password);
      let user: UserRow | undefined;
      try {
        const result = await db.query<UserRow>(
          'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email, created_at',
          [email, passwordHash],
        );
        user = result.rows[0];
      } catch (error) {
        if ((error as { code?: string }).code === '23505') throw conflict('이미 가입된 이메일입니다');
        throw error;
      }
      if (!user) throw new Error('사용자 생성 실패');
      setRefreshCookie(reply, await refreshTokens.issue(user.id));
      return reply.status(201).send(ok({ user: toUser(user), ...(await tokenFor(user.id)) }));
    },
  );

  app.post<{ Body: { email: string; password: string } }>(
    '/auth/login',
    {
      config: { rateLimit },
      preHandler: enforceEmailLimit,
      schema: {
        tags: ['인증'],
        summary: '로그인',
        description:
          'Access Token(JWT, 기본 15분)을 발급하고 Refresh Token 을 httpOnly 쿠키로 준다. 이후 요청은 Authorization: Bearer <token> 헤더를 쓰고, 만료되면 POST /auth/refresh 로 새 Access Token 을 받는다.',
        body: credentialsBody,
        response: {
          200: { type: 'object', properties: { data: { type: 'object', properties: tokenProperties } } },
          ...errorResponses(400, 401, 429),
        },
      },
    },
    async (request, reply) => {
      const email = request.body.email.trim().toLowerCase();
      const { rows } = await db.query<{ id: number; password_hash: string }>(
        'SELECT id, password_hash FROM users WHERE lower(email) = $1',
        [email],
      );
      const user = rows[0];
      if (!user) {
        await burnPasswordCheck(request.body.password);
        throw unauthorized('이메일 또는 비밀번호가 올바르지 않습니다');
      }
      if (!(await verifyPassword(request.body.password, user.password_hash))) {
        throw unauthorized('이메일 또는 비밀번호가 올바르지 않습니다');
      }
      setRefreshCookie(reply, await refreshTokens.issue(user.id));
      return ok(await tokenFor(user.id));
    },
  );

  app.post(
    '/auth/refresh',
    {
      // 탭마다 페이지를 열 때 한 번씩 부르므로 로그인보다 넉넉하게 둔다.
      config: { rateLimit: { max: 60, timeWindow: '1 minute' } },
      schema: {
        tags: ['인증'],
        summary: 'Access Token 갱신 (Refresh Token 쿠키)',
        description:
          'httpOnly 쿠키의 Refresh Token 으로 새 Access Token 을 발급하고, Refresh Token 도 새것으로 바꾼다(교체). 이미 교체된 토큰이 다시 쓰이면 탈취로 보고 같은 로그인의 토큰을 모두 폐기한 뒤 401 을 응답한다.',
        response: {
          200: { type: 'object', properties: { data: { type: 'object', properties: tokenProperties } } },
          ...errorResponses(401, 429),
        },
      },
    },
    async (request, reply) => {
      const token = request.cookies[REFRESH_COOKIE];
      if (!token) throw unauthorized('로그인이 필요합니다');
      try {
        const result = await refreshTokens.rotate(token);
        if (result.kind === 'rotated') setRefreshCookie(reply, result.token);
        return ok(await tokenFor(result.userId));
      } catch (error) {
        clearRefreshCookie(reply);
        throw error;
      }
    },
  );

  app.post(
    '/auth/logout',
    {
      schema: {
        tags: ['인증'],
        summary: '로그아웃 (이 로그인의 Refresh Token 폐기)',
        description:
          'Refresh Token 쿠키가 속한 로그인 묶음의 토큰을 모두 폐기하고 쿠키를 지운다. 쿠키가 없거나 이미 폐기된 토큰이어도 204 로 응답한다. 이미 받은 Access Token 은 만료(기본 15분)까지 유효하므로 클라이언트가 메모리에서 지운다.',
        response: { 204: { type: 'null' } },
      },
    },
    async (request, reply) => {
      const token = request.cookies[REFRESH_COOKIE];
      if (token) await refreshTokens.revoke(token);
      clearRefreshCookie(reply);
      return reply.status(204).send();
    },
  );

  app.get(
    '/users/me',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['인증'],
        summary: '내 정보',
        description: 'Access Token 의 사용자 id·이메일·가입 시각을 돌려준다.',
        security: bearerAuth,
        response: { 200: { type: 'object', properties: { data: userSchema } }, ...errorResponses(401) },
      },
    },
    async (request) => {
      const { rows } = await db.query<UserRow>('SELECT id, email, created_at FROM users WHERE id = $1', [
        request.userId,
      ]);
      const user = rows[0];
      if (!user) throw unauthorized('사용자를 찾을 수 없습니다');
      return ok(toUser(user));
    },
  );
};
