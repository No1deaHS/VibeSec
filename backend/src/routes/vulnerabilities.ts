import type { FastifyPluginAsync } from 'fastify';
import type { Db } from '../db/pool.js';
import { conflict, notFound } from '../lib/errors.js';
import { errorResponses, idParam, ok } from '../lib/http.js';
import { refreshScanSummary } from '../pipeline/scoring.js';
import { bearerAuth } from '../plugins/auth.js';
import { toVulnerabilityDetail, type VulnerabilityRow, vulnerabilityDetailSchema } from './vulnerability-view.js';

export interface VulnerabilityRouteOptions {
  db: Db;
}

interface FeedbackBody {
  status?: 'OPEN' | 'FALSE_POSITIVE';
  adoption?: 'ACCEPTED' | 'REJECTED' | null;
}

export const vulnerabilityRoutes: FastifyPluginAsync<VulnerabilityRouteOptions> = async (app, { db }) => {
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
        summary: '피드백 기록: 오탐 신고(status)·추천 채택 여부(adoption)',
        description:
          'status=FALSE_POSITIVE 로 오탐을 신고하면 점수에서 제외된다. adoption 은 유효한 추천 코드(suggestionStatus=VALID)가 있을 때만 기록할 수 있으며 채택률 지표에 쓰인다.',
        security: bearerAuth,
        params: idParam('vulnId'),
        body: {
          type: 'object',
          additionalProperties: false,
          minProperties: 1,
          properties: {
            status: { type: 'string', enum: ['OPEN', 'FALSE_POSITIVE'] },
            adoption: { type: ['string', 'null'], enum: ['ACCEPTED', 'REJECTED', null] },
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
      const current = await loadOwned(vulnId, request.userId);
      const { status, adoption } = request.body;
      if (adoption && current.suggestion_status !== 'VALID') {
        throw conflict('유효한 추천 코드가 없는 취약점은 채택 여부를 기록할 수 없습니다');
      }
      await db.query(
        `UPDATE vulnerabilities
            SET status = COALESCE($2, status),
                adoption = CASE WHEN $3 THEN $4 ELSE adoption END,
                feedback_at = now()
          WHERE id = $1`,
        [vulnId, status ?? null, adoption !== undefined, adoption ?? null],
      );
      if (status && status !== current.status) await refreshScanSummary(db, current.scan_id);
      return ok(toVulnerabilityDetail(await loadOwned(vulnId, request.userId)));
    },
  );
};
