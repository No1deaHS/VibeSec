import type { FastifyPluginAsync } from 'fastify';
import { type Db, withTransaction } from '../db/pool.js';
import { AppError, notFound, validationError } from '../lib/errors.js';
import { errorResponses, idParam, ok, paged, pageMetaSchema, pagingQuerySchema, toIso, toPaging } from '../lib/http.js';
import type { ScanQueue } from '../pipeline/queue.js';
import type { ScanEventHub } from '../pipeline/scan-events.js';
import { bearerAuth } from '../plugins/auth.js';
import { classifyFile, MAX_FILE_BYTES } from '../scanner/languages.js';
import { ruleCodesForOwasp } from '../scanner/rules.js';
import { toVulnerabilityItem, type VulnerabilityRow, vulnerabilityItemSchema } from './vulnerability-view.js';

export interface ScanRouteOptions {
  db: Db;
  queue: ScanQueue;
  events: ScanEventHub;
  uploadMaxBytes: number;
  uploadMaxFiles: number;
  scanRateLimitMax: number;
  maxActiveScans: number;
}

const SCAN_STATUSES = ['QUEUED', 'RUNNING', 'COMPLETED', 'FAILED'] as const;

interface ScanRow {
  id: number;
  name: string;
  status: string;
  stage: string | null;
  score: number | null;
  file_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  error_message: string | null;
  queued_at: Date;
  started_at: Date | null;
  finished_at: Date | null;
  project_id: number | null;
  project_name: string | null;
  ai_enabled: boolean;
  dependency_check: boolean;
}

const SCAN_COLUMNS = `id, name, status, stage, score, file_count, critical_count, high_count, medium_count, low_count,
  error_message, queued_at, started_at, finished_at, project_id, ai_enabled, dependency_check,
  (SELECT p.name FROM projects p WHERE p.id = scans.project_id) AS project_name`;

const scanSchema = {
  type: 'object',
  properties: {
    id: { type: 'integer' },
    name: { type: 'string' },
    status: { type: 'string', enum: SCAN_STATUSES },
    stage: { type: ['string', 'null'], description: 'RUNNING 중 단계: AST → AI → SCORE' },
    score: { type: ['integer', 'null'], description: '0~100 보안 점수 (완료 후)' },
    fileCount: { type: 'integer' },
    counts: {
      type: 'object',
      properties: {
        critical: { type: 'integer' },
        high: { type: 'integer' },
        medium: { type: 'integer' },
        low: { type: 'integer' },
      },
    },
    errorMessage: { type: ['string', 'null'] },
    queuedAt: { type: 'string', format: 'date-time' },
    startedAt: { type: ['string', 'null'], format: 'date-time' },
    finishedAt: { type: ['string', 'null'], format: 'date-time' },
    project: {
      type: ['object', 'null'],
      description: '묶인 프로젝트 (추이 대시보드)',
      properties: { id: { type: 'integer' }, name: { type: 'string' } },
    },
    aiEnabled: { type: 'boolean', description: 'AI 검증 사용 여부 (false 면 코드가 외부 AI 로 전송되지 않음)' },
    dependencyCheck: { type: 'boolean', description: '의존성 점검(OSV·npm 레지스트리 조회) 사용 여부' },
  },
} as const;

const toScan = (row: ScanRow) => ({
  id: row.id,
  name: row.name,
  status: row.status,
  stage: row.stage,
  score: row.score,
  fileCount: row.file_count,
  counts: { critical: row.critical_count, high: row.high_count, medium: row.medium_count, low: row.low_count },
  errorMessage: row.error_message,
  queuedAt: toIso(row.queued_at),
  startedAt: toIso(row.started_at),
  finishedAt: toIso(row.finished_at),
  project: row.project_id ? { id: row.project_id, name: row.project_name ?? '' } : null,
  aiEnabled: row.ai_enabled,
  dependencyCheck: row.dependency_check,
});

/** 업로드 경로 정규화: 상대 경로만 허용하고 ..·드라이브 문자·제어 문자는 거부한다. */
export function normalizeUploadPath(raw: string): string | null {
  const path = raw
    .replace(/\\/g, '/')
    .replace(/^(?:\.\/)+/, '')
    .replace(/^\/+/, '');
  if (!path || path.length > 500) return null;
  // biome-ignore lint/suspicious/noControlCharactersInRegex: 제어 문자 거부가 목적
  if (/[\u0000-\u001f\u007f]/.test(path) || /^[a-zA-Z]:/.test(path)) return null;
  if (path.split('/').some((segment) => segment === '' || segment === '.' || segment === '..')) return null;
  return path;
}

const escapeLike = (value: string) => value.replace(/[\\%_]/g, (c) => `\\${c}`);

export const scanRoutes: FastifyPluginAsync<ScanRouteOptions> = async (app, opts) => {
  const { db, queue } = opts;

  async function loadOwnedScan(scanId: number, userId: number): Promise<ScanRow> {
    const { rows } = await db.query<ScanRow>(`SELECT ${SCAN_COLUMNS} FROM scans WHERE id = $1 AND user_id = $2`, [
      scanId,
      userId,
    ]);
    // 다른 사용자의 스캔은 존재 여부도 드러내지 않도록 404 로 응답한다.
    if (!rows[0]) throw notFound('스캔');
    return rows[0];
  }

  // ── 코드 업로드 + 스캔 요청 (비동기) ─────────────────────
  app.post<{
    Body: {
      name: string;
      projectName?: string;
      aiAnalysis?: boolean;
      dependencyCheck?: boolean;
      files: Array<{ path: string; content: string }>;
    };
  }>(
    '/scans',
    {
      preHandler: app.authenticate,
      bodyLimit: opts.uploadMaxBytes,
      config: { rateLimit: { max: opts.scanRateLimitMax, timeWindow: '1 minute' } },
      schema: {
        tags: ['스캔'],
        summary: '코드 업로드 및 스캔 요청',
        description:
          '소스 파일 목록을 업로드하면 즉시 202 를 응답하고 워커가 비동기로 분석한다. Location 헤더의 URL 을 폴링해 상태를 확인한다.',
        security: bearerAuth,
        body: {
          type: 'object',
          required: ['name', 'files'],
          additionalProperties: false,
          properties: {
            name: { type: 'string', minLength: 1, maxLength: 100, pattern: '\\S' },
            projectName: {
              type: 'string',
              minLength: 1,
              maxLength: 100,
              pattern: '\\S',
              description: '같은 이름(대소문자 무시)의 프로젝트에 묶는다. 없으면 새로 만든다.',
            },
            aiAnalysis: {
              type: 'boolean',
              default: true,
              description:
                'AI 검증 사용. true 면 취약점 후보 구간과 주변 문맥(시크릿 마스킹)을 Anthropic API 로 보내 검증·수정 코드를 받는다. false 면 AST 결과만 저장하고 추천 재생성도 할 수 없다.',
            },
            dependencyCheck: {
              type: 'boolean',
              default: true,
              description:
                '의존성 점검. true 면 package.json 의 직접 의존성 이름·버전(같은 폴더 package-lock.json 의 설치 버전)을 OSV.dev 와 npm 레지스트리에 조회해 알려진 취약점(VS-VULN-DEP)과 없는·의심스러운 패키지(VS-UNKNOWN-PKG)를 찾는다. 코드는 보내지 않는다.',
            },
            files: {
              type: 'array',
              minItems: 1,
              maxItems: opts.uploadMaxFiles,
              items: {
                type: 'object',
                required: ['path', 'content'],
                additionalProperties: false,
                properties: {
                  path: { type: 'string', minLength: 1, maxLength: 500 },
                  content: { type: 'string', maxLength: 2_000_000 },
                },
              },
            },
          },
        },
        response: {
          202: {
            type: 'object',
            properties: {
              data: {
                type: 'object',
                properties: { id: { type: 'integer' }, status: { type: 'string', enum: ['QUEUED'] } },
              },
            },
          },
          ...errorResponses(400, 401, 413, 429),
        },
      },
    },
    async (request, reply) => {
      const seen = new Set<string>();
      const files = request.body.files.map((file) => {
        const path = normalizeUploadPath(file.path);
        if (!path) throw validationError(`허용되지 않는 파일 경로입니다: ${file.path.slice(0, 100)}`);
        if (seen.has(path)) throw validationError(`중복된 파일 경로입니다: ${path}`);
        seen.add(path);
        const { language, skipReason } = classifyFile(path);
        if (!language) return { path, language: 'unknown', content: null, status: 'SKIPPED', skipReason };
        if (Buffer.byteLength(file.content, 'utf8') > MAX_FILE_BYTES) {
          return { path, language, content: null, status: 'SKIPPED', skipReason: '파일이 너무 큽니다 (최대 512KB)' };
        }
        if (file.content.includes('\u0000')) {
          return { path, language, content: null, status: 'SKIPPED', skipReason: '바이너리 파일' };
        }
        return { path, language, content: file.content, status: 'PENDING', skipReason: null };
      });
      if (!files.some((f) => f.status === 'PENDING')) {
        throw validationError(
          '분석할 수 있는 파일이 없습니다. 지원 형식: .js .jsx .ts .tsx .mjs .cjs .html .ejs .hbs .pug .njk (AST 분석), .sql .rules (Supabase·Firebase 접근 규칙), .env .json .yml 등 (시크릿 검사)',
        );
      }

      const scanId = await withTransaction(db, async (client) => {
        // 사용자별 잠금 후 진행 중 스캔 수를 세어 동시 요청으로 상한을 넘지 못하게 한다 (저장 공간·AI 비용 남용 방지).
        await client.query('SELECT pg_advisory_xact_lock($1)', [request.userId]);
        const active = await client.query<{ n: number }>(
          "SELECT COUNT(*)::int AS n FROM scans WHERE user_id = $1 AND status IN ('QUEUED', 'RUNNING')",
          [request.userId],
        );
        if ((active.rows[0]?.n ?? 0) >= opts.maxActiveScans) {
          throw new AppError(
            429,
            'RATE_LIMITED',
            `진행 중인 스캔이 너무 많습니다 (최대 ${opts.maxActiveScans}개). 끝난 뒤 다시 시도하세요.`,
          );
        }
        // 프로젝트: 같은 이름(대소문자 무시)이 있으면 그 프로젝트, 없으면 새로 만든다.
        const projectName = request.body.projectName?.trim();
        const project = projectName
          ? await client.query<{ id: number }>(
              `INSERT INTO projects (user_id, name) VALUES ($1, $2)
               ON CONFLICT (user_id, (lower(name))) DO UPDATE SET name = projects.name
               RETURNING id`,
              [request.userId, projectName],
            )
          : null;
        const { rows } = await client.query<{ id: number }>(
          `INSERT INTO scans (user_id, name, file_count, project_id, ai_enabled, dependency_check)
           VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
          [
            request.userId,
            request.body.name.trim(),
            files.length,
            project?.rows[0]?.id ?? null,
            request.body.aiAnalysis ?? true,
            request.body.dependencyCheck ?? true,
          ],
        );
        const id = rows[0]?.id;
        if (!id) throw new Error('스캔 생성 실패');
        await client.query(
          `INSERT INTO scan_files (scan_id, path, language, content, status, skip_reason)
           SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[])`,
          [
            id,
            files.map((f) => f.path),
            files.map((f) => f.language),
            files.map((f) => f.content),
            files.map((f) => f.status),
            files.map((f) => f.skipReason),
          ],
        );
        return id;
      });

      try {
        await queue.enqueue(scanId);
      } catch (error) {
        // DB 에는 QUEUED 로 남아 있으므로 워커의 복구 루프가 다시 큐에 넣는다.
        request.log.error({ err: error, scanId }, '스캔 큐 등록 실패');
      }
      return reply
        .status(202)
        .header('Location', `/api/v1/scans/${scanId}`)
        .send(ok({ id: scanId, status: 'QUEUED' }));
    },
  );

  app.get<{ Querystring: { page?: number; size?: number; status?: string; projectId?: number } }>(
    '/scans',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['스캔'],
        summary: '내 스캔 목록',
        security: bearerAuth,
        querystring: {
          type: 'object',
          additionalProperties: false,
          properties: {
            ...pagingQuerySchema,
            status: { type: 'string', enum: SCAN_STATUSES },
            projectId: { type: 'integer', minimum: 1 },
          },
        },
        response: {
          200: { type: 'object', properties: { data: { type: 'array', items: scanSchema }, meta: pageMetaSchema } },
          ...errorResponses(400, 401),
        },
      },
    },
    async (request) => {
      const paging = toPaging(request.query);
      const status = request.query.status ?? null;
      const projectId = request.query.projectId ?? null;
      const filter = 'user_id = $1 AND ($2::text IS NULL OR status = $2) AND ($3::bigint IS NULL OR project_id = $3)';
      const [{ rows }, count] = await Promise.all([
        db.query<ScanRow>(
          `SELECT ${SCAN_COLUMNS} FROM scans WHERE ${filter} ORDER BY queued_at DESC, id DESC LIMIT $4 OFFSET $5`,
          [request.userId, status, projectId, paging.size, paging.offset],
        ),
        db.query<{ total: number }>(`SELECT COUNT(*)::int AS total FROM scans WHERE ${filter}`, [
          request.userId,
          status,
          projectId,
        ]),
      ]);
      return paged(rows.map(toScan), { page: paging.page, size: paging.size, total: count.rows[0]?.total ?? 0 });
    },
  );

  app.get<{ Params: { scanId: number } }>(
    '/scans/:scanId',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['스캔'],
        summary: '스캔 상태·요약 (폴링 대상)',
        security: bearerAuth,
        params: idParam('scanId'),
        response: { 200: { type: 'object', properties: { data: scanSchema } }, ...errorResponses(401, 404) },
      },
    },
    async (request) => ok(toScan(await loadOwnedScan(request.params.scanId, request.userId))),
  );

  // ── 진행 상황 실시간 구독 (SSE) ─────────────────────────
  app.get<{ Params: { scanId: number } }>(
    '/scans/:scanId/events',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['스캔'],
        summary: '스캔 진행 상황 실시간 구독 (SSE)',
        description:
          'text/event-stream 으로 status 이벤트(스캔 요약 + AI 검증 진행 done/total)를 보낸다. 완료·실패하면 마지막 이벤트를 보내고 연결을 닫는다. 브라우저 EventSource 는 Authorization 헤더를 붙일 수 없으므로 fetch 스트리밍으로 구독한다. 연결이 안 되는 환경은 GET /scans/{scanId} 폴링으로 대체한다.',
        security: bearerAuth,
        params: idParam('scanId'),
        response: errorResponses(401, 404),
      },
    },
    async (request, reply) => {
      const { scanId } = request.params;
      const userId = request.userId;
      const first = await loadOwnedScan(scanId, userId); // 남의 스캔이면 스트림을 열기 전에 404

      reply.hijack();
      const res = reply.raw;
      // hijack 한 응답에는 onSend 훅의 보안 헤더가 붙지 않으므로 직접 붙인다.
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-store, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
        'X-Content-Type-Options': 'nosniff',
      });

      let closed = false;
      let progress: { done: number; total: number } | null = null;
      const write = (chunk: string) => {
        if (!closed) res.write(chunk);
      };
      const publish = (row: ScanRow) => {
        const inAi = row.status === 'RUNNING' && row.stage === 'AI';
        write(`event: status\ndata: ${JSON.stringify({ ...toScan(row), progress: inAi ? progress : null })}\n\n`);
        if (row.status === 'COMPLETED' || row.status === 'FAILED') close();
      };
      const refresh = async () => {
        try {
          const { rows } = await db.query<ScanRow>(`SELECT ${SCAN_COLUMNS} FROM scans WHERE id = $1 AND user_id = $2`, [
            scanId,
            userId,
          ]);
          if (rows[0]) publish(rows[0]);
          else {
            write('event: deleted\ndata: {}\n\n');
            close();
          }
        } catch (err) {
          request.log.warn({ err, scanId }, 'SSE 상태 조회 실패');
        }
      };
      const unsubscribe = opts.events.subscribe(scanId, (event) => {
        if (event.total !== undefined) progress = { done: event.done ?? 0, total: event.total };
        void refresh();
      });
      const heartbeat = setInterval(() => write(': ping\n\n'), 15_000); // 프록시의 유휴 연결 끊김 방지
      const fallback = setInterval(() => void refresh(), 5_000); // 알림을 놓쳐도 진행되도록
      const maxAge = setTimeout(() => close(), 10 * 60_000); // 한 연결은 최대 10분, 클라이언트가 다시 연결
      function close() {
        if (closed) return;
        closed = true;
        unsubscribe();
        clearInterval(heartbeat);
        clearInterval(fallback);
        clearTimeout(maxAge);
        res.end();
      }
      request.raw.on('close', close);
      publish(first);
    },
  );

  app.delete<{ Params: { scanId: number } }>(
    '/scans/:scanId',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['스캔'],
        summary: '스캔과 업로드 원문 삭제',
        security: bearerAuth,
        params: idParam('scanId'),
        response: { 204: { type: 'null' }, ...errorResponses(401, 404) },
      },
    },
    async (request, reply) => {
      const { rowCount } = await db.query('DELETE FROM scans WHERE id = $1 AND user_id = $2', [
        request.params.scanId,
        request.userId,
      ]);
      if (!rowCount) throw notFound('스캔');
      return reply.status(204).send();
    },
  );

  // ── 파일 ────────────────────────────────────────────────
  const fileSchema = {
    type: 'object',
    properties: {
      id: { type: 'integer' },
      path: { type: 'string' },
      language: { type: 'string' },
      status: { type: 'string', enum: ['PENDING', 'ANALYZED', 'SKIPPED', 'FAILED'] },
      skipReason: { type: ['string', 'null'] },
      contentAvailable: { type: 'boolean' },
      vulnerabilityCount: { type: 'integer' },
    },
  } as const;

  app.get<{ Params: { scanId: number } }>(
    '/scans/:scanId/files',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['스캔'],
        summary: '파일 목록과 파일별 취약점 수',
        security: bearerAuth,
        params: idParam('scanId'),
        response: {
          200: { type: 'object', properties: { data: { type: 'array', items: fileSchema } } },
          ...errorResponses(401, 404),
        },
      },
    },
    async (request) => {
      await loadOwnedScan(request.params.scanId, request.userId);
      const { rows } = await db.query<{
        id: number;
        path: string;
        language: string;
        status: string;
        skip_reason: string | null;
        content_available: boolean;
        vulnerability_count: number;
      }>(
        `SELECT f.id, f.path, f.language, f.status, f.skip_reason, (f.content IS NOT NULL) AS content_available,
                COUNT(v.id) FILTER (WHERE v.ai_verdict <> 'REJECTED')::int AS vulnerability_count
           FROM scan_files f
           LEFT JOIN vulnerabilities v ON v.scan_file_id = f.id
          WHERE f.scan_id = $1
          GROUP BY f.id
          ORDER BY f.path`,
        [request.params.scanId],
      );
      return ok(
        rows.map((r) => ({
          id: r.id,
          path: r.path,
          language: r.language,
          status: r.status,
          skipReason: r.skip_reason,
          contentAvailable: r.content_available,
          vulnerabilityCount: r.vulnerability_count,
        })),
      );
    },
  );

  app.get<{ Params: { scanId: number; fileId: number } }>(
    '/scans/:scanId/files/:fileId',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['스캔'],
        summary: '하이라이팅용 파일 원문과 취약 구간',
        security: bearerAuth,
        params: {
          type: 'object',
          required: ['scanId', 'fileId'],
          properties: { scanId: { type: 'integer', minimum: 1 }, fileId: { type: 'integer', minimum: 1 } },
        },
        response: {
          200: {
            type: 'object',
            properties: {
              data: {
                type: 'object',
                properties: {
                  id: { type: 'integer' },
                  path: { type: 'string' },
                  language: { type: 'string' },
                  content: { type: 'string' },
                  highlights: {
                    type: 'array',
                    items: {
                      type: 'object',
                      properties: {
                        vulnerabilityId: { type: 'integer' },
                        ruleCode: { type: 'string' },
                        severity: { type: 'string' },
                        aiVerdict: { type: 'string' },
                        startLine: { type: 'integer' },
                        endLine: { type: 'integer' },
                        startCol: { type: ['integer', 'null'] },
                        endCol: { type: ['integer', 'null'] },
                      },
                    },
                  },
                },
              },
            },
          },
          ...errorResponses(401, 404),
        },
      },
    },
    async (request) => {
      const { scanId, fileId } = request.params;
      const { rows } = await db.query<{ id: number; path: string; language: string; content: string | null }>(
        `SELECT f.id, f.path, f.language, f.content
           FROM scan_files f JOIN scans s ON s.id = f.scan_id
          WHERE f.id = $1 AND f.scan_id = $2 AND s.user_id = $3`,
        [fileId, scanId, request.userId],
      );
      const file = rows[0];
      if (!file) throw notFound('파일');
      if (file.content === null) throw notFound('파일 원문(보관 기간이 지났거나 분석 대상이 아님)');
      const highlights = await db.query<{
        id: number;
        rule_code: string;
        severity: string;
        ai_verdict: string;
        start_line: number;
        end_line: number;
        start_col: number | null;
        end_col: number | null;
      }>(
        `SELECT id, rule_code, severity, ai_verdict, start_line, end_line, start_col, end_col
           FROM vulnerabilities WHERE scan_file_id = $1 ORDER BY start_line, id`,
        [fileId],
      );
      return ok({
        id: file.id,
        path: file.path,
        language: file.language,
        content: file.content,
        highlights: highlights.rows.map((h) => ({
          vulnerabilityId: h.id,
          ruleCode: h.rule_code,
          severity: h.severity,
          aiVerdict: h.ai_verdict,
          startLine: h.start_line,
          endLine: h.end_line,
          startCol: h.start_col,
          endCol: h.end_col,
        })),
      });
    },
  );

  // ── 취약점 목록 ─────────────────────────────────────────
  app.get<{
    Params: { scanId: number };
    Querystring: {
      page?: number;
      size?: number;
      severity?: string;
      owasp?: string;
      path?: string;
      status?: 'OPEN' | 'FALSE_POSITIVE';
      includeRejected?: boolean;
    };
  }>(
    '/scans/:scanId/vulnerabilities',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['취약점'],
        summary: '취약점 목록·필터',
        description:
          '심각도 → 파일 경로 → 줄 순으로 정렬한다. AI 가 오탐으로 판정한 항목은 includeRejected=true 일 때만 포함한다.',
        security: bearerAuth,
        params: idParam('scanId'),
        querystring: {
          type: 'object',
          additionalProperties: false,
          properties: {
            ...pagingQuerySchema,
            severity: {
              type: 'string',
              pattern: '^(CRITICAL|HIGH|MEDIUM|LOW)(,(CRITICAL|HIGH|MEDIUM|LOW))*$',
              description: '쉼표로 여러 개 지정 (예: CRITICAL,HIGH)',
            },
            owasp: { type: 'string', pattern: '^A(0[1-9]|10)$' },
            path: { type: 'string', maxLength: 500, description: '파일 경로 접두어' },
            status: { type: 'string', enum: ['OPEN', 'FALSE_POSITIVE'] },
            includeRejected: { type: 'boolean', default: false },
          },
        },
        response: {
          200: {
            type: 'object',
            properties: { data: { type: 'array', items: vulnerabilityItemSchema }, meta: pageMetaSchema },
          },
          ...errorResponses(400, 401, 404),
        },
      },
    },
    async (request) => {
      const { scanId } = request.params;
      await loadOwnedScan(scanId, request.userId);
      const q = request.query;
      const paging = toPaging(q);

      const params: unknown[] = [scanId];
      const where = ['v.scan_id = $1'];
      const bind = (value: unknown) => {
        params.push(value);
        return `$${params.length}`;
      };
      if (q.severity) where.push(`v.severity = ANY(${bind(q.severity.split(','))}::text[])`);
      if (q.owasp) where.push(`v.rule_code = ANY(${bind(ruleCodesForOwasp(q.owasp))}::text[])`);
      if (q.path) where.push(`f.path LIKE ${bind(`${escapeLike(q.path)}%`)} ESCAPE '\\'`);
      if (q.status) where.push(`v.status = ${bind(q.status)}`);
      if (!q.includeRejected) where.push(`v.ai_verdict <> 'REJECTED'`);
      const whereSql = where.join(' AND ');

      const from = 'FROM vulnerabilities v JOIN scan_files f ON f.id = v.scan_file_id';
      const [{ rows }, count] = await Promise.all([
        db.query<VulnerabilityRow>(
          `SELECT v.*, f.path AS file_path, f.language ${from}
            WHERE ${whereSql}
            ORDER BY CASE v.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END,
                     f.path, v.start_line, v.id
            LIMIT ${bind(paging.size)} OFFSET ${bind(paging.offset)}`,
          params,
        ),
        db.query<{ total: number }>(`SELECT COUNT(*)::int AS total ${from} WHERE ${whereSql}`, params.slice(0, -2)),
      ]);
      return paged(rows.map(toVulnerabilityItem), {
        page: paging.page,
        size: paging.size,
        total: count.rows[0]?.total ?? 0,
      });
    },
  );
};
