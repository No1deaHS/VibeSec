import type { FastifyPluginAsync } from 'fastify';
import { type Db, withTransaction } from '../db/pool.js';
import { conflict, notFound } from '../lib/errors.js';
import { errorResponses, idParam, ok, toIso } from '../lib/http.js';
import type { ScanQueue } from '../pipeline/queue.js';
import { refreshScanSummary } from '../pipeline/scoring.js';
import { bearerAuth } from '../plugins/auth.js';
import { toVulnerabilityDetail, type VulnerabilityRow, vulnerabilityDetailSchema } from './vulnerability-view.js';

export interface VulnerabilityRouteOptions {
  db: Db;
  queue: ScanQueue;
  /** 추천 재생성에는 AI(Anthropic API 키)가 필요하다 */
  aiEnabled: boolean;
}

interface FeedbackBody {
  status?: 'OPEN' | 'FALSE_POSITIVE';
  adoption?: 'ACCEPTED' | 'REJECTED' | null;
  suggestionVersion?: number;
}

/** 취약점마다 만들 수 있는 추천 버전 수 (스캔 때 만든 1번 포함). AI 비용 상한 역할도 한다. */
export const MAX_SUGGESTION_VERSIONS = 5;

interface SuggestionRow {
  id: number;
  version: number;
  status: string;
  code: string | null;
  explanation: string | null;
  error: string | null;
  model: string | null;
  hint: string | null;
  created_at: Date;
  finished_at: Date | null;
}

const SUGGESTION_COLUMNS = 'id, version, status, code, explanation, error, model, hint, created_at, finished_at';

const suggestionSchema = {
  type: 'object',
  properties: {
    version: { type: 'integer' },
    status: {
      type: 'string',
      enum: ['PENDING', 'VALID', 'INVALID', 'NONE', 'FAILED'],
      description: 'PENDING: 만드는 중 · VALID/INVALID: 구문 검증 결과 · NONE: 코드 없음 · FAILED: 생성 실패',
    },
    code: { type: ['string', 'null'] },
    explanation: { type: ['string', 'null'] },
    error: { type: ['string', 'null'] },
    model: { type: ['string', 'null'] },
    hint: { type: ['string', 'null'] },
    current: { type: 'boolean', description: '지금 보여 주는 버전' },
    adopted: { type: 'boolean', description: '채택 여부를 기록한 버전' },
    createdAt: { type: 'string', format: 'date-time' },
    finishedAt: { type: ['string', 'null'], format: 'date-time' },
  },
} as const;

const toSuggestion = (row: SuggestionRow, vuln: Pick<VulnerabilityRow, 'suggestion_version' | 'adopted_version'>) => ({
  version: row.version,
  status: row.status,
  code: row.code,
  explanation: row.explanation,
  error: row.error,
  model: row.model,
  hint: row.hint,
  current: row.version === vuln.suggestion_version,
  adopted: row.version === vuln.adopted_version,
  createdAt: toIso(row.created_at),
  finishedAt: toIso(row.finished_at),
});

/** 사용자 요청 문구는 프롬프트에 들어가므로 제어 문자를 지우고 한 줄로 만든다. */
const cleanHint = (hint: string | undefined) =>
  // biome-ignore lint/suspicious/noControlCharactersInRegex: 제어 문자 제거가 목적
  hint?.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim() || null;

export const vulnerabilityRoutes: FastifyPluginAsync<VulnerabilityRouteOptions> = async (app, opts) => {
  const { db, queue } = opts;

  async function loadOwned(vulnId: number, userId: number): Promise<VulnerabilityRow> {
    const { rows } = await db.query<VulnerabilityRow>(
      `SELECT v.*, f.path AS file_path, f.language
         FROM vulnerabilities v
         JOIN scan_files f ON f.id = v.scan_file_id
         JOIN scans s ON s.id = v.scan_id
        WHERE v.id = $1 AND s.user_id = $2`,
      [vulnId, userId],
    );
    if (!rows[0]) throw notFound('취약점');
    return rows[0];
  }

  app.get<{ Params: { vulnId: number } }>(
    '/vulnerabilities/:vulnId',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['취약점'],
        summary: '취약점 상세 (규칙·위치·AI 판정·추천 코드)',
        description:
          '규칙(OWASP·CWE)·위치·코드 조각(시크릿 마스킹)·AI 판정과 설명·지금 보여 주는 추천 코드와 검증 상태·피드백(오탐 신고·채택)을 돌려준다. 다른 사용자의 취약점은 404.',
        security: bearerAuth,
        params: idParam('vulnId'),
        response: {
          200: { type: 'object', properties: { data: vulnerabilityDetailSchema } },
          ...errorResponses(401, 404),
        },
      },
    },
    async (request) => ok(toVulnerabilityDetail(await loadOwned(request.params.vulnId, request.userId))),
  );

  app.patch<{ Params: { vulnId: number }; Body: FeedbackBody }>(
    '/vulnerabilities/:vulnId',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['취약점'],
        summary: '피드백 기록: 오탐 신고(status)·추천 채택 여부(adoption)·보여 줄 추천 버전(suggestionVersion)',
        description:
          'status=FALSE_POSITIVE 로 오탐을 신고하면 점수에서 제외된다. suggestionVersion 으로 지금 보여 줄 추천 버전을 고른다. adoption 은 지금 버전이 유효한 추천 코드(VALID)일 때만 기록할 수 있으며, 채택한 버전 번호와 함께 채택률 지표에 쓰인다.',
        security: bearerAuth,
        params: idParam('vulnId'),
        body: {
          type: 'object',
          additionalProperties: false,
          minProperties: 1,
          properties: {
            status: { type: 'string', enum: ['OPEN', 'FALSE_POSITIVE'] },
            adoption: { type: ['string', 'null'], enum: ['ACCEPTED', 'REJECTED', null] },
            suggestionVersion: { type: 'integer', minimum: 1 },
          },
        },
        response: {
          200: { type: 'object', properties: { data: vulnerabilityDetailSchema } },
          ...errorResponses(400, 401, 404, 409),
        },
      },
    },
    async (request) => {
      const { vulnId } = request.params;
      const before = await loadOwned(vulnId, request.userId);
      const { status, adoption, suggestionVersion } = request.body;

      if (suggestionVersion !== undefined && suggestionVersion !== before.suggestion_version) {
        const { rows } = await db.query<SuggestionRow>(
          `SELECT ${SUGGESTION_COLUMNS} FROM suggestions WHERE vulnerability_id = $1 AND version = $2`,
          [vulnId, suggestionVersion],
        );
        const target = rows[0];
        if (!target) throw notFound('추천 버전');
        if (!target.code) throw conflict('코드가 없는 추천 버전은 고를 수 없습니다');
        await db.query(
          `UPDATE vulnerabilities
              SET suggested_code = $2, suggestion_status = $3, suggestion_error = $4, suggestion_version = $5
            WHERE id = $1`,
          [vulnId, target.code, target.status, target.error, target.version],
        );
      }
      const current = suggestionVersion !== undefined ? await loadOwned(vulnId, request.userId) : before;
      if (adoption && current.suggestion_status !== 'VALID') {
        throw conflict('유효한 추천 코드가 없는 취약점은 채택 여부를 기록할 수 없습니다');
      }
      if (status !== undefined || adoption !== undefined) {
        await db.query(
          `UPDATE vulnerabilities
              SET status = COALESCE($2, status),
                  adoption = CASE WHEN $3 THEN $4 ELSE adoption END,
                  adopted_version = CASE WHEN $3 THEN (CASE WHEN $4::text IS NULL THEN NULL ELSE suggestion_version END)
                                         ELSE adopted_version END,
                  feedback_at = now()
            WHERE id = $1`,
          [vulnId, status ?? null, adoption !== undefined, adoption ?? null],
        );
      }
      if (status && status !== before.status) await refreshScanSummary(db, before.scan_id);
      return ok(toVulnerabilityDetail(await loadOwned(vulnId, request.userId)));
    },
  );

  // ── 추천 버전 목록 ──────────────────────────────────────
  app.get<{ Params: { vulnId: number } }>(
    '/vulnerabilities/:vulnId/suggestions',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['취약점'],
        summary: '추천 코드 버전 목록 (최신순, 재생성 진행 상태 폴링 대상)',
        description:
          '스캔 때 만든 1번부터 다시 만든 버전까지 최신순으로 돌려준다. current 는 지금 보여 주는 버전, adopted 는 채택 여부를 기록한 버전이다. 재생성을 요청했으면 새 버전의 status 가 PENDING 에서 바뀔 때까지 폴링한다.',
        security: bearerAuth,
        params: idParam('vulnId'),
        response: {
          200: { type: 'object', properties: { data: { type: 'array', items: suggestionSchema } } },
          ...errorResponses(401, 404),
        },
      },
    },
    async (request) => {
      const vuln = await loadOwned(request.params.vulnId, request.userId);
      const { rows } = await db.query<SuggestionRow>(
        `SELECT ${SUGGESTION_COLUMNS} FROM suggestions WHERE vulnerability_id = $1 ORDER BY version DESC`,
        [vuln.id],
      );
      return ok(rows.map((row) => toSuggestion(row, vuln)));
    },
  );

  // ── 추천 재생성 (비동기) ────────────────────────────────
  app.post<{ Params: { vulnId: number }; Body: { hint?: string } | undefined }>(
    '/vulnerabilities/:vulnId/suggestions',
    {
      preHandler: app.authenticate,
      config: { rateLimit: { max: 10, timeWindow: '1 minute' } },
      schema: {
        tags: ['취약점'],
        summary: '추천 코드 다시 만들기 (비동기)',
        description: `이전 추천과 다른 대안을 AI 로 다시 만든다. 즉시 202 + PENDING 버전을 응답하고 워커가 채운다. Location 의 버전 목록을 폴링해 완료를 확인한다. 취약점마다 최대 ${MAX_SUGGESTION_VERSIONS}개, 만드는 중인 버전이 있으면 409. hint 로 원하는 수정 방향(200자 이내)을 줄 수 있다.`,
        security: bearerAuth,
        params: idParam('vulnId'),
        body: {
          type: 'object',
          additionalProperties: false,
          properties: { hint: { type: 'string', maxLength: 200 } },
        },
        response: {
          202: { type: 'object', properties: { data: suggestionSchema } },
          ...errorResponses(400, 401, 404, 409, 429),
        },
      },
    },
    async (request, reply) => {
      const { vulnId } = request.params;
      const vuln = await loadOwned(vulnId, request.userId);
      if (!opts.aiEnabled) throw conflict('AI 검증이 설정되지 않아 추천을 다시 만들 수 없습니다');

      const created = await withTransaction(db, async (client) => {
        // 같은 취약점에 대한 동시 요청을 줄 세워 버전 번호·개수 검사가 겹치지 않게 한다.
        const { rows } = await client.query<{ has_source: boolean; ai_enabled: boolean }>(
          `SELECT f.content IS NOT NULL AS has_source, s.ai_enabled
             FROM vulnerabilities v JOIN scan_files f ON f.id = v.scan_file_id JOIN scans s ON s.id = v.scan_id
            WHERE v.id = $1
              FOR UPDATE OF v`,
          [vulnId],
        );
        // AI 검증을 끄고 올린 코드는 재생성으로도 외부 AI 에 보내지 않는다.
        if (rows[0] && !rows[0].ai_enabled) throw conflict('AI 검증을 끄고 점검한 스캔이라 추천을 만들 수 없습니다');
        if (!rows[0]?.has_source) throw conflict('원문 보관 기간(7일)이 지나 추천을 다시 만들 수 없습니다');
        const stats = await client.query<{ count: number; pending: number; latest: number }>(
          `SELECT COUNT(*)::int AS count,
                  COUNT(*) FILTER (WHERE status = 'PENDING')::int AS pending,
                  COALESCE(MAX(version), 0)::int AS latest
             FROM suggestions WHERE vulnerability_id = $1`,
          [vulnId],
        );
        const { count = 0, pending = 0, latest = 0 } = stats.rows[0] ?? {};
        if (pending > 0) throw conflict('추천을 만드는 중입니다. 끝난 뒤 다시 요청하세요');
        if (count >= MAX_SUGGESTION_VERSIONS) {
          throw conflict(`추천은 취약점마다 최대 ${MAX_SUGGESTION_VERSIONS}개까지 만들 수 있습니다`);
        }
        const inserted = await client.query<SuggestionRow>(
          `INSERT INTO suggestions (vulnerability_id, version, status, hint)
           VALUES ($1, $2, 'PENDING', $3)
           RETURNING ${SUGGESTION_COLUMNS}`,
          [vulnId, latest + 1, cleanHint(request.body?.hint)],
        );
        return inserted.rows[0] as SuggestionRow;
      });

      try {
        await queue.enqueueSuggestion(created.id);
      } catch (error) {
        request.log.error({ err: error, suggestionId: created.id }, '추천 재생성 큐 등록 실패');
        await db.query(`UPDATE suggestions SET status = 'FAILED', error = $2, finished_at = now() WHERE id = $1`, [
          created.id,
          '작업 대기열에 등록하지 못했습니다. 다시 요청하세요',
        ]);
        throw error;
      }
      return reply
        .status(202)
        .header('Location', `/api/v1/vulnerabilities/${vulnId}/suggestions`)
        .send(ok(toSuggestion(created, vuln)));
    },
  );
};
