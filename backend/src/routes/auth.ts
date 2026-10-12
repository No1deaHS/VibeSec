import type { FastifyPluginAsync, FastifyRequest } from 'fastify';
import type { Db } from '../db/pool.js';
import { AppError, conflict, unauthorized } from '../lib/errors.js';
import { errorResponses, ok, toIso } from '../lib/http.js';
import type { JwtService } from '../lib/jwt.js';
import { burnPasswordCheck, hashPassword, verifyPassword } from '../lib/password.js';
import { bearerAuth } from '../plugins/auth.js';

export interface AuthRouteOptions {
  db: Db;
  jwt: JwtService;
  authRateLimitMax: number;
}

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

export const authRoutes: FastifyPluginAsync<AuthRouteOptions> = async (app, { db, jwt, authRateLimitMax }) => {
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
        description: 'Access Token(JWT)을 발급한다. 이후 요청은 Authorization: Bearer <token> 헤더를 쓴다.',
        body: credentialsBody,
        response: {
          200: { type: 'object', properties: { data: { type: 'object', properties: tokenProperties } } },
          ...errorResponses(400, 401, 429),
        },
      },
    },
    async (request) => {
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
      return ok(await tokenFor(user.id));
    },
  );

  app.get(
    '/users/me',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['인증'],
        summary: '내 정보',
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
