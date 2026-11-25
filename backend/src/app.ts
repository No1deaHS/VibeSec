import cookie from '@fastify/cookie';
import rateLimit from '@fastify/rate-limit';
import swagger from '@fastify/swagger';
import swaggerUi from '@fastify/swagger-ui';
import Fastify, { type FastifyError, type FastifyInstance, type FastifyServerOptions } from 'fastify';
import type { Config } from './config.js';
import type { Db } from './db/pool.js';
import { GitHubClient } from './github/client.js';
import { AppError, codeForStatus } from './lib/errors.js';
import { JwtService } from './lib/jwt.js';
import { RefreshTokenService } from './lib/refresh-tokens.js';
import type { ScanQueue } from './pipeline/queue.js';
import { ScanEventHub } from './pipeline/scan-events.js';
import { registerAuth } from './plugins/auth.js';
import { authRoutes } from './routes/auth.js';
import { githubRoutes, githubWebhookRoutes } from './routes/github.js';
import { metricsRoutes } from './routes/metrics.js';
import { projectRoutes } from './routes/projects.js';
import { reportRoutes } from './routes/reports.js';
import { ruleRoutes } from './routes/rules.js';
import { scanRoutes } from './routes/scans.js';
import { vulnerabilityRoutes } from './routes/vulnerabilities.js';

export interface AppDeps {
  config: Config;
  db: Db;
  queue: ScanQueue;
  logger?: FastifyServerOptions['logger'];
}

export async function buildApp({ config, db, queue, logger = false }: AppDeps): Promise<FastifyInstance> {
  const app = Fastify({
    logger,
    trustProxy: config.trustProxy,
    bodyLimit: 1024 * 1024,
  });

  // ── 공통 오류 형식 { error: { code, message } } ─────────
  app.setErrorHandler((error: FastifyError | AppError, request, reply) => {
    if (error instanceof AppError) {
      return reply.status(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    if ('validation' in error && error.validation) {
      return reply.status(400).send({ error: { code: 'VALIDATION_ERROR', message: error.message } });
    }
    const status = error.statusCode ?? 500;
    if (status >= 400 && status < 500) {
      const message = status === 429 ? '요청이 너무 많습니다. 잠시 후 다시 시도하세요.' : error.message;
      return reply.status(status).send({ error: { code: codeForStatus(status), message } });
    }
    request.log.error({ err: error }, '처리되지 않은 오류');
    return reply.status(500).send({ error: { code: 'INTERNAL_ERROR', message: '서버 오류가 발생했습니다' } });
  });
  app.setNotFoundHandler((_request, reply) =>
    reply.status(404).send({ error: { code: 'NOT_FOUND', message: '요청한 경로를 찾을 수 없습니다' } }),
  );

  // ── 보안 헤더 ───────────────────────────────────────────
  app.addHook('onSend', async (request, reply, payload) => {
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    reply.header('Referrer-Policy', 'no-referrer');
    reply.header('Cross-Origin-Resource-Policy', 'same-origin');
    if (!request.url.startsWith('/docs')) {
      reply.header('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
    }
    if (request.url.startsWith('/api/')) reply.header('Cache-Control', 'no-store');
    if (config.nodeEnv === 'production') {
      reply.header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    return payload;
  });

  await app.register(rateLimit, { global: true, max: config.rateLimitMax, timeWindow: '1 minute' });
  // Refresh Token 쿠키 읽기·쓰기 (서명 없이: 토큰 자체가 추측 불가능한 무작위 값이고 DB 해시로 검증한다)
  await app.register(cookie);

  // ── OpenAPI (Swagger) ─────────────────────────────────
  await app.register(swagger, {
    openapi: {
      openapi: '3.0.3',
      info: {
        title: 'VibeSec API',
        version: '0.1.0',
        description:
          'AI 보조 코딩 코드의 보안 취약점을 점검하고 리팩토링을 추천하는 API. 응답 형식: 성공 { data, meta? }, 실패 { error: { code, message } }. 오래 걸리는 작업은 202 + Location 헤더로 응답하고 GET 으로 상태를 폴링한다.',
      },
      tags: [
        { name: '인증', description: '회원가입·로그인' },
        { name: '스캔', description: '코드 업로드와 비동기 스캔' },
        { name: '취약점', description: '탐지 결과 조회와 피드백' },
        { name: '프로젝트', description: '같은 코드베이스의 스캔을 묶은 점수·취약점 추이' },
        { name: 'GitHub', description: 'GitHub App 연동: PR 의 바뀐 파일 스캔과 결과 코멘트' },
        { name: '가이드', description: '탐지 규칙과 개선 가이드' },
        { name: '지표', description: '탐지 정확도·채택률' },
      ],
      components: {
        securitySchemes: { bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' } },
      },
    },
  });
  await app.register(swaggerUi, { routePrefix: '/docs', staticCSP: true });

  const jwt = new JwtService(config.jwtSecret, config.jwtTtl);
  registerAuth(app, jwt);

  // 스캔 진행 알림(LISTEN 연결)은 첫 SSE 구독 때 열고 서버가 닫힐 때 정리한다.
  const events = new ScanEventHub(db, app.log);
  app.addHook('onClose', async () => events.close());

  app.get('/health', { schema: { hide: true } }, async () => {
    await db.query('SELECT 1');
    return { data: { status: 'ok' } };
  });

  await app.register(
    async (api) => {
      await api.register(authRoutes, {
        db,
        jwt,
        refreshTokens: new RefreshTokenService(db, config.refreshTtlDays),
        authRateLimitMax: config.authRateLimitMax,
        secureCookie: config.nodeEnv === 'production',
      });
      await api.register(scanRoutes, {
        db,
        queue,
        events,
        uploadMaxBytes: config.uploadMaxBytes,
        uploadMaxFiles: config.uploadMaxFiles,
        scanRateLimitMax: config.scanRateLimitMax,
        maxActiveScans: config.maxActiveScans,
      });
      await api.register(vulnerabilityRoutes, { db, queue, aiEnabled: Boolean(config.anthropicApiKey) });
      await api.register(projectRoutes, { db });
      await api.register(reportRoutes, { db });
      await api.register(ruleRoutes);
      await api.register(metricsRoutes, { db });
      await api.register(githubWebhookRoutes, { db, queue, github: config.github });
      await api.register(githubRoutes, {
        db,
        queue,
        github: config.github,
        client: config.github
          ? new GitHubClient({
              apiUrl: config.github.apiUrl,
              appId: config.github.appId,
              privateKey: config.github.privateKey,
            })
          : null,
        linkRateLimitMax: config.authRateLimitMax,
      });
    },
    { prefix: '/api/v1' },
  );

  return app;
}
