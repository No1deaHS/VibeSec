/**
 * GitHub App 연동 API
 * - POST /webhooks/github: 서명(X-Hub-Signature-256) 검증 → Delivery ID 로 중복 제거 → 큐 등록 후 바로 202
 * - 설치 연결: "GitHub 연결" 버튼 → state 발급 → GitHub 설치 → Setup URL(화면)이 installation_id·state 로 연결 요청
 */
import { createHash, randomBytes } from 'node:crypto';
import type { FastifyPluginAsync } from 'fastify';
import type { GithubAppConfig } from '../config.js';
import type { Db } from '../db/pool.js';
import type { GitHubClient } from '../github/client.js';
import { InvalidWebhookError, parseWebhook, verifySignature } from '../github/webhook.js';
import { AppError, conflict, notFound, unauthorized, upstreamError, validationError } from '../lib/errors.js';
import { errorResponses, idParam, ok, toIso } from '../lib/http.js';
import type { ScanQueue } from '../pipeline/queue.js';
import { bearerAuth } from '../plugins/auth.js';

export interface GithubRouteOptions {
  db: Db;
  queue: ScanQueue;
  /** null 이면 GitHub 연동을 쓰지 않는 서버 (연결 API·Webhook 이 404) */
  github: GithubAppConfig | null;
  client: GitHubClient | null;
  linkRateLimitMax: number;
}

/** GitHub 는 Webhook 본문을 25MB 까지 보내지만 PR·설치 이벤트는 훨씬 작다. */
const WEBHOOK_BODY_LIMIT = 5 * 1024 * 1024;
/** 연결 요청 state 유효 시간 */
const STATE_TTL_MINUTES = 15;
/** GitHub 와 서버의 시계 차이 허용 */
const CLOCK_SKEW_MS = 2 * 60_000;

const disabled = () => new AppError(404, 'NOT_FOUND', '이 서버에는 GitHub App 연동이 설정되지 않았습니다');
const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');

// ── Webhook ────────────────────────────────────────────────

/**
 * 서명은 받은 바이트 그대로 계산해야 하므로 이 플러그인 안에서만 JSON 파서를 원문(Buffer) 파서로 바꾼다.
 * (다른 API 의 JSON 파싱에는 영향 없음 — Fastify 플러그인 캡슐화)
 */
export const githubWebhookRoutes: FastifyPluginAsync<Pick<GithubRouteOptions, 'db' | 'queue' | 'github'>> = async (
  app,
  opts,
) => {
  app.removeContentTypeParser('application/json');
  app.addContentTypeParser(
    'application/json',
    { parseAs: 'buffer', bodyLimit: WEBHOOK_BODY_LIMIT },
    (_request, body, done) => done(null, body),
  );

  app.post(
    '/webhooks/github',
    {
      bodyLimit: WEBHOOK_BODY_LIMIT,
      schema: {
        tags: ['GitHub'],
        summary: 'GitHub App Webhook 수신',
        description:
          'GitHub 가 보내는 Webhook. X-Hub-Signature-256(HMAC-SHA256)이 틀리면 401. X-GitHub-Delivery 가 이미 받은 값이면 200(DUPLICATE)으로 처리하지 않는다. pull_request(opened·synchronize·reopened)와 installation(created·deleted·suspend·unsuspend)만 큐에 넣고 바로 202, 나머지 이벤트는 200(IGNORED).',
        response: {
          200: {
            type: 'object',
            properties: {
              data: {
                type: 'object',
                properties: {
                  deliveryId: { type: 'string' },
                  status: { type: 'string', enum: ['DUPLICATE', 'IGNORED', 'PONG'] },
                },
              },
            },
          },
          202: {
            type: 'object',
            properties: {
              data: {
                type: 'object',
                properties: { deliveryId: { type: 'string' }, status: { type: 'string', enum: ['QUEUED'] } },
              },
            },
          },
          ...errorResponses(400, 401, 404, 413),
        },
      },
    },
    async (request, reply) => {
      const secret = opts.github?.webhookSecret;
      if (!secret) throw disabled();
      const body = Buffer.isBuffer(request.body) ? request.body : Buffer.alloc(0);
      const signature = request.headers['x-hub-signature-256'];
      if (!verifySignature(secret, body, typeof signature === 'string' ? signature : undefined)) {
        // 서명이 틀린 요청의 헤더는 보낸 쪽 마음대로이므로 길이를 잘라 기록한다.
        request.log.warn(
          { delivery: String(request.headers['x-github-delivery'] ?? '').slice(0, 64) },
          'Webhook 서명 불일치',
        );
        throw unauthorized('Webhook 서명이 올바르지 않습니다');
      }

      const deliveryId = request.headers['x-github-delivery'];
      const event = request.headers['x-github-event'];
      if (typeof deliveryId !== 'string' || !/^[0-9a-zA-Z-]{1,64}$/.test(deliveryId)) {
        throw validationError('X-GitHub-Delivery 헤더가 올바르지 않습니다');
      }
      if (typeof event !== 'string' || !/^[a-z_]{1,50}$/.test(event)) {
        throw validationError('X-GitHub-Event 헤더가 올바르지 않습니다');
      }
      if (event === 'ping') return reply.status(200).send(ok({ deliveryId, status: 'PONG' }));

      let parsed: ReturnType<typeof parseWebhook>;
      try {
        parsed = parseWebhook(event, JSON.parse(body.toString('utf8')));
      } catch (error) {
        if (error instanceof InvalidWebhookError) throw validationError(error.message);
        if (error instanceof SyntaxError) throw validationError('본문이 JSON 형식이 아닙니다');
        throw error;
      }
      if (!parsed) return reply.status(200).send(ok({ deliveryId, status: 'IGNORED' }));

      // 같은 Delivery ID 는 한 번만 처리한다. 처리에 실패(FAILED)한 전달을 GitHub 에서 재전송한 경우만 다시 받는다.
      const { rows } = await opts.db.query<{ run: number }>(
        `INSERT INTO webhook_events (delivery_id, event, action, installation_id, payload)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (delivery_id) DO UPDATE
            SET status = 'QUEUED', note = NULL, run = webhook_events.run + 1, processed_at = NULL
          WHERE webhook_events.status = 'FAILED'
         RETURNING run`,
        [deliveryId, parsed.event, parsed.action, parsed.installationId, JSON.stringify(parsed.data)],
      );
      const run = rows[0]?.run;
      if (run === undefined) return reply.status(200).send(ok({ deliveryId, status: 'DUPLICATE' }));

      try {
        await opts.queue.enqueueGithubEvent(deliveryId, run);
      } catch (error) {
        // DB 에는 QUEUED 로 남아 있으므로 워커의 정리 작업이 다시 큐에 넣는다.
        request.log.error({ err: error, deliveryId }, 'Webhook 큐 등록 실패');
      }
      return reply.status(202).send(ok({ deliveryId, status: 'QUEUED' }));
    },
  );
};

// ── 설치 연결 ──────────────────────────────────────────────

interface InstallationRow {
  installation_id: number;
  account_login: string;
  account_type: string;
  ai_enabled: boolean;
  dependency_check: boolean;
  suspended_at: Date | null;
  linked_at: Date;
}

const INSTALLATION_COLUMNS =
  'installation_id, account_login, account_type, ai_enabled, dependency_check, suspended_at, linked_at';

const installationProperties = {
  installationId: { type: 'integer' },
  account: {
    type: 'object',
    properties: { login: { type: 'string' }, type: { type: 'string', description: 'User 또는 Organization' } },
  },
  aiAnalysis: { type: 'boolean', description: '이 설치의 PR 스캔에 AI 검증 사용' },
  dependencyCheck: { type: 'boolean', description: '이 설치의 PR 스캔에 의존성 점검 사용' },
  suspended: { type: 'boolean' },
  linkedAt: { type: 'string', format: 'date-time' },
  manageUrl: { type: 'string', description: 'GitHub 에서 저장소 선택을 바꾸거나 App 을 제거하는 화면' },
} as const;

const installationSchema = { type: 'object', properties: installationProperties } as const;

const installationWithReposSchema = {
  type: 'object',
  properties: {
    ...installationProperties,
    repositories: {
      type: ['object', 'null'],
      properties: {
        total: { type: 'integer' },
        items: {
          type: 'array',
          items: {
            type: 'object',
            properties: { fullName: { type: 'string' }, private: { type: 'boolean' }, url: { type: 'string' } },
          },
        },
      },
    },
    repositoryError: { type: ['string', 'null'] },
  },
} as const;

export const githubRoutes: FastifyPluginAsync<GithubRouteOptions> = async (app, opts) => {
  const { db } = opts;

  const toInstallation = (row: InstallationRow, webUrl: string) => ({
    installationId: row.installation_id,
    account: { login: row.account_login, type: row.account_type },
    aiAnalysis: row.ai_enabled,
    dependencyCheck: row.dependency_check,
    suspended: row.suspended_at !== null,
    linkedAt: toIso(row.linked_at),
    manageUrl:
      row.account_type === 'Organization'
        ? `${webUrl}/organizations/${encodeURIComponent(row.account_login)}/settings/installations/${row.installation_id}`
        : `${webUrl}/settings/installations/${row.installation_id}`,
  });

  const requireGithub = () => {
    if (!opts.github || !opts.client) throw disabled();
    return { github: opts.github, client: opts.client };
  };

  app.get(
    '/github/installations',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['GitHub'],
        summary: '연결한 GitHub App 설치와 저장소 목록',
        description:
          '저장소 목록은 GitHub 에서 바로 가져온다 (설치마다 처음 100개). 서버에 App 설정이 없으면 enabled=false.',
        security: bearerAuth,
        response: {
          200: {
            type: 'object',
            properties: {
              data: {
                type: 'object',
                properties: {
                  enabled: { type: 'boolean' },
                  appUrl: { type: ['string', 'null'], description: 'GitHub 의 App 공개 페이지' },
                  installations: { type: 'array', items: installationWithReposSchema },
                },
              },
            },
          },
          ...errorResponses(401),
        },
      },
    },
    async (request) => {
      if (!opts.github || !opts.client) return ok({ enabled: false, appUrl: null, installations: [] });
      const { github, client } = requireGithub();
      const { rows } = await db.query<InstallationRow>(
        `SELECT ${INSTALLATION_COLUMNS} FROM github_installations WHERE user_id = $1 ORDER BY linked_at`,
        [request.userId],
      );
      const installations = await Promise.all(
        rows.map(async (row) => {
          try {
            const { total, repos } = await client.listInstallationRepos(row.installation_id);
            return {
              ...toInstallation(row, github.webUrl),
              repositories: {
                total,
                items: repos.map((r) => ({ fullName: r.fullName, private: r.private, url: r.htmlUrl })),
              },
              repositoryError: null,
            };
          } catch (error) {
            request.log.warn({ err: error, installationId: row.installation_id }, '설치 저장소 목록 조회 실패');
            return {
              ...toInstallation(row, github.webUrl),
              repositories: null,
              repositoryError: 'GitHub 에서 저장소 목록을 가져오지 못했습니다',
            };
          }
        }),
      );
      return ok({ enabled: true, appUrl: `${github.webUrl}/apps/${github.slug}`, installations });
    },
  );

  app.post(
    '/github/link-state',
    {
      preHandler: app.authenticate,
      config: { rateLimit: { max: opts.linkRateLimitMax, timeWindow: '1 minute' } },
      schema: {
        tags: ['GitHub'],
        summary: 'App 설치 링크 발급 (state 포함)',
        description: `${STATE_TTL_MINUTES}분 동안 한 번 쓸 수 있는 state 를 만들어 GitHub App 설치 주소에 붙여 준다. 설치가 끝나면 GitHub 가 Setup URL 로 state 를 돌려준다.`,
        security: bearerAuth,
        response: {
          201: {
            type: 'object',
            properties: {
              data: {
                type: 'object',
                properties: {
                  installUrl: { type: 'string' },
                  expiresAt: { type: 'string', format: 'date-time' },
                },
              },
            },
          },
          ...errorResponses(401, 404, 429),
        },
      },
    },
    async (request, reply) => {
      const { github } = requireGithub();
      const state = randomBytes(32).toString('base64url');
      const { rows } = await db.query<{ expires_at: Date }>(
        `INSERT INTO github_link_states (state_hash, user_id, expires_at)
         VALUES ($1, $2, now() + make_interval(mins => $3)) RETURNING expires_at`,
        [sha256(state), request.userId, STATE_TTL_MINUTES],
      );
      const installUrl = `${github.webUrl}/apps/${encodeURIComponent(github.slug)}/installations/new?state=${state}`;
      return reply.status(201).send(ok({ installUrl, expiresAt: toIso(rows[0]?.expires_at) }));
    },
  );

  app.post<{ Body: { installationId: number; state: string } }>(
    '/github/installations',
    {
      preHandler: app.authenticate,
      config: { rateLimit: { max: opts.linkRateLimitMax, timeWindow: '1 minute' } },
      schema: {
        tags: ['GitHub'],
        summary: '설치를 내 계정에 연결 (Setup URL 에서 호출)',
        description:
          'GitHub 가 Setup URL 로 돌려준 installation_id 와 state 로 연결한다. state 는 이 사용자가 발급받은 것이어야 하고 한 번만 쓸 수 있다. GitHub API 로 설치가 실제로 있는지 확인하고, installation_id 위조를 막기 위해 state 발급 뒤에 설치(또는 저장소 선택 변경)된 설치만 새로 연결한다. 이미 다른 계정에 연결된 설치는 409.',
        security: bearerAuth,
        body: {
          type: 'object',
          required: ['installationId', 'state'],
          additionalProperties: false,
          properties: {
            installationId: { type: 'integer', minimum: 1 },
            state: { type: 'string', minLength: 20, maxLength: 200 },
          },
        },
        response: {
          201: { type: 'object', properties: { data: installationSchema } },
          ...errorResponses(400, 401, 404, 409, 429, 502),
        },
      },
    },
    async (request, reply) => {
      const { github, client } = requireGithub();
      const { installationId, state } = request.body;
      const stateHash = sha256(state);
      const invalidState = () =>
        validationError('연결 요청이 만료되었거나 올바르지 않습니다. 설정 화면에서 "GitHub 연결"을 다시 눌러 주세요');

      const pending = await db.query(
        'SELECT 1 FROM github_link_states WHERE state_hash = $1 AND user_id = $2 AND expires_at > now()',
        [stateHash, request.userId],
      );
      if (!pending.rowCount) throw invalidState();

      let info: Awaited<ReturnType<GitHubClient['getInstallation']>>;
      try {
        info = await client.getInstallation(installationId);
      } catch (error) {
        // GitHub 일시 오류면 state 를 남겨 두어 새로고침으로 다시 시도할 수 있게 한다.
        request.log.warn({ err: error, installationId }, 'GitHub 설치 조회 실패');
        throw upstreamError('GitHub 에서 설치 정보를 확인하지 못했습니다. 잠시 후 다시 시도하세요');
      }
      // state 는 여기서 한 번만 쓴다 (같은 state 로 다른 installation_id 를 계속 시도하지 못하게).
      const consumed = await db.query<{ created_at: Date }>(
        'DELETE FROM github_link_states WHERE state_hash = $1 AND user_id = $2 RETURNING created_at',
        [stateHash, request.userId],
      );
      const stateCreatedAt = consumed.rows[0]?.created_at;
      if (!stateCreatedAt) throw invalidState();
      if (!info) throw notFound('이 GitHub App 의 설치');

      const current = (
        await db.query<{ user_id: number }>('SELECT user_id FROM github_installations WHERE installation_id = $1', [
          installationId,
        ])
      ).rows[0];
      if (current && current.user_id !== request.userId) throw conflict('다른 VibeSec 계정에 이미 연결된 설치입니다');
      if (!current) {
        // installation_id 는 주소에 붙어 오는 값이라 위조할 수 있다. 연결 버튼을 누른 뒤에 설치(또는 설정 변경)된
        // 설치만 받아, 남이 예전에 설치해 둔 installation_id 를 가져다 연결하지 못하게 한다.
        const changedAt = Date.parse(info.updatedAt ?? info.createdAt ?? '');
        if (!Number.isFinite(changedAt) || changedAt < stateCreatedAt.getTime() - CLOCK_SKEW_MS) {
          throw conflict(
            '"GitHub 연결"을 누른 뒤에 설치한 App 만 연결할 수 있습니다. GitHub 에서 App 을 제거(Uninstall)한 뒤 다시 연결해 주세요',
          );
        }
      }

      const { rows } = await db.query<InstallationRow>(
        `INSERT INTO github_installations (installation_id, user_id, account_login, account_type, suspended_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (installation_id) DO UPDATE
            SET account_login = EXCLUDED.account_login, account_type = EXCLUDED.account_type,
                suspended_at = EXCLUDED.suspended_at
          WHERE github_installations.user_id = EXCLUDED.user_id
         RETURNING ${INSTALLATION_COLUMNS}`,
        [
          installationId,
          request.userId,
          info.account.login.slice(0, 100),
          info.account.type.slice(0, 20),
          info.suspendedAt,
        ],
      );
      const row = rows[0];
      if (!row) throw conflict('다른 VibeSec 계정에 이미 연결된 설치입니다');
      request.log.info({ installationId, account: info.account.login }, 'GitHub 설치 연결');
      return reply.status(201).send(ok(toInstallation(row, github.webUrl)));
    },
  );

  app.patch<{ Params: { installationId: number }; Body: { aiAnalysis?: boolean; dependencyCheck?: boolean } }>(
    '/github/installations/:installationId',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['GitHub'],
        summary: '설치별 PR 스캔 설정 (AI 검증·의존성 점검)',
        description:
          '이 설치에서 받는 PR 스캔의 AI 검증(aiAnalysis)·의존성 점검(dependencyCheck)을 켜고 끈다. 다음 PR 스캔부터 적용된다. 내 계정에 연결된 설치가 아니면 404.',
        security: bearerAuth,
        params: idParam('installationId'),
        body: {
          type: 'object',
          additionalProperties: false,
          minProperties: 1,
          properties: { aiAnalysis: { type: 'boolean' }, dependencyCheck: { type: 'boolean' } },
        },
        response: {
          200: { type: 'object', properties: { data: installationSchema } },
          ...errorResponses(400, 401, 404),
        },
      },
    },
    async (request) => {
      const { github } = requireGithub();
      const { rows } = await db.query<InstallationRow>(
        `UPDATE github_installations
            SET ai_enabled = COALESCE($3, ai_enabled), dependency_check = COALESCE($4, dependency_check)
          WHERE installation_id = $1 AND user_id = $2
          RETURNING ${INSTALLATION_COLUMNS}`,
        [
          request.params.installationId,
          request.userId,
          request.body.aiAnalysis ?? null,
          request.body.dependencyCheck ?? null,
        ],
      );
      const row = rows[0];
      if (!row) throw notFound('연결된 설치');
      return ok(toInstallation(row, github.webUrl));
    },
  );

  app.delete<{ Params: { installationId: number } }>(
    '/github/installations/:installationId',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['GitHub'],
        summary: '설치 연결 해제',
        description:
          'VibeSec 쪽 연결만 지운다 (이후 PR 은 스캔하지 않음). GitHub 의 App 설치는 manageUrl 에서 직접 제거한다.',
        security: bearerAuth,
        params: idParam('installationId'),
        response: { 204: { type: 'null' }, ...errorResponses(401, 404) },
      },
    },
    async (request, reply) => {
      requireGithub();
      const { rowCount } = await db.query(
        'DELETE FROM github_installations WHERE installation_id = $1 AND user_id = $2',
        [request.params.installationId, request.userId],
      );
      if (!rowCount) throw notFound('연결된 설치');
      return reply.status(204).send();
    },
  );
};
