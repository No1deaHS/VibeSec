import type { FastifyPluginAsync } from 'fastify';
import { type BenchmarkReport, evaluateBenchmark } from '../benchmark/evaluate.js';
import type { Db } from '../db/pool.js';
import { errorResponses, ok } from '../lib/http.js';
import { bearerAuth } from '../plugins/auth.js';

export interface MetricsRouteOptions {
  db: Db;
}

const rate = (num: number, den: number): number | null => (den === 0 ? null : Math.round((num / den) * 1000) / 1000);
const nullableNumber = { type: ['number', 'null'] } as const;

// 벤치마크는 코드가 바뀌지 않는 한 결과가 같으므로 프로세스당 한 번만 계산한다.
let benchmarkCache: BenchmarkReport | null = null;
const benchmark = () => {
  benchmarkCache ??= evaluateBenchmark();
  return benchmarkCache;
};

export const metricsRoutes: FastifyPluginAsync<MetricsRouteOptions> = async (app, { db }) => {
  app.get(
    '/metrics',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['지표'],
        summary: '성과 지표: 탐지 정확도·채택률 (+ 오탐 신고율·스캔 완료율)',
        description:
          'detection: 라벨된 벤치마크(규칙 12종 × 취약 5 + 안전 5, HTML XSS 사례 포함) 기준 Precision/Recall. adoption: 채택 ÷ 유효 추천(VALID)이 제공된 취약점 수 (내 계정 기준).',
        security: bearerAuth,
        response: {
          200: {
            type: 'object',
            properties: {
              data: {
                type: 'object',
                properties: {
                  detection: {
                    type: 'object',
                    properties: {
                      precision: nullableNumber,
                      recall: nullableNumber,
                      rulesCovered: { type: 'integer' },
                      cases: { type: 'integer' },
                    },
                  },
                  adoption: {
                    type: 'object',
                    properties: {
                      eligible: { type: 'integer' },
                      accepted: { type: 'integer' },
                      rejected: { type: 'integer' },
                      pending: { type: 'integer' },
                      rate: nullableNumber,
                    },
                  },
                  falsePositive: {
                    type: 'object',
                    properties: { reported: { type: 'integer' }, total: { type: 'integer' }, rate: nullableNumber },
                  },
                  scans: {
                    type: 'object',
                    properties: {
                      total: { type: 'integer' },
                      completed: { type: 'integer' },
                      failed: { type: 'integer' },
                      completionRate: nullableNumber,
                      avgDurationMs: { type: ['integer', 'null'] },
                    },
                  },
                },
              },
            },
          },
          ...errorResponses(401),
        },
      },
    },
    async (request) => {
      const userId = request.userId;
      const [vulns, scans] = await Promise.all([
        db.query<{ eligible: number; accepted: number; rejected: number; shown: number; reported: number }>(
          `SELECT COUNT(*) FILTER (WHERE v.suggestion_status = 'VALID')::int AS eligible,
                  COUNT(*) FILTER (WHERE v.suggestion_status = 'VALID' AND v.adoption = 'ACCEPTED')::int AS accepted,
                  COUNT(*) FILTER (WHERE v.suggestion_status = 'VALID' AND v.adoption = 'REJECTED')::int AS rejected,
                  COUNT(*) FILTER (WHERE v.ai_verdict <> 'REJECTED')::int AS shown,
                  COUNT(*) FILTER (WHERE v.ai_verdict <> 'REJECTED' AND v.status = 'FALSE_POSITIVE')::int AS reported
             FROM vulnerabilities v JOIN scans s ON s.id = v.scan_id
            WHERE s.user_id = $1`,
          [userId],
        ),
        db.query<{ total: number; completed: number; failed: number; avg_ms: number | null }>(
          `SELECT COUNT(*)::int AS total,
                  COUNT(*) FILTER (WHERE status = 'COMPLETED')::int AS completed,
                  COUNT(*) FILTER (WHERE status = 'FAILED')::int AS failed,
                  (AVG(EXTRACT(EPOCH FROM (finished_at - started_at)) * 1000)
                     FILTER (WHERE status = 'COMPLETED'))::int AS avg_ms
             FROM scans WHERE user_id = $1`,
          [userId],
        ),
      ]);
      const v = vulns.rows[0] ?? { eligible: 0, accepted: 0, rejected: 0, shown: 0, reported: 0 };
      const s = scans.rows[0] ?? { total: 0, completed: 0, failed: 0, avg_ms: null };
      const report = benchmark();
      return ok({
        detection: {
          precision: report.total.precision,
          recall: report.total.recall,
          rulesCovered: report.rulesCovered,
          cases: report.total.tp + report.total.fn + report.total.fp + report.total.tn,
        },
        adoption: {
          eligible: v.eligible,
          accepted: v.accepted,
          rejected: v.rejected,
          pending: v.eligible - v.accepted - v.rejected,
          rate: rate(v.accepted, v.eligible),
        },
        falsePositive: { reported: v.reported, total: v.shown, rate: rate(v.reported, v.shown) },
        scans: {
          total: s.total,
          completed: s.completed,
          failed: s.failed,
          completionRate: rate(s.completed, s.completed + s.failed),
          avgDurationMs: s.avg_ms,
        },
      });
    },
  );
};
