/**
 * 프로젝트 단위 추이 (2차 범위): 같은 코드베이스를 여러 번 스캔한 결과를 묶어 점수·취약점 변화를 본다.
 * 프로젝트는 업로드할 때 projectName 으로 만들어지거나 이어진다 (POST /scans).
 */
import type { FastifyPluginAsync } from 'fastify';
import type { Db } from '../db/pool.js';
import { notFound } from '../lib/errors.js';
import { errorResponses, idParam, ok, paged, pageMetaSchema, pagingQuerySchema, toIso, toPaging } from '../lib/http.js';
import { bearerAuth } from '../plugins/auth.js';
import { findRule } from '../scanner/rules.js';

export interface ProjectRouteOptions {
  db: Db;
}

/** 목록의 미니 추이선에 쓰는 최근 완료 스캔 수 / 상세 추이에 담는 최근 완료 스캔 수 */
const RECENT_SCORES = 10;
const TREND_LIMIT = 50;

interface ProjectRow {
  id: number;
  name: string;
  created_at: Date;
  scan_count: number;
  last_scanned_at: Date | null;
  recent_scores: number[] | null;
}

interface TrendRow {
  id: number;
  name: string;
  score: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  finished_at: Date;
}

const PROJECT_SELECT = `
  SELECT p.id, p.name, p.created_at,
         (SELECT COUNT(*)::int FROM scans s WHERE s.project_id = p.id) AS scan_count,
         (SELECT MAX(s.queued_at) FROM scans s WHERE s.project_id = p.id) AS last_scanned_at,
         (SELECT array_agg(t.score ORDER BY t.finished_at, t.id)
            FROM (SELECT s.score, s.finished_at, s.id FROM scans s
                   WHERE s.project_id = p.id AND s.status = 'COMPLETED'
                   ORDER BY s.finished_at DESC, s.id DESC LIMIT ${RECENT_SCORES}) t) AS recent_scores
    FROM projects p`;

const countsSchema = {
  type: 'object',
  properties: {
    critical: { type: 'integer' },
    high: { type: 'integer' },
    medium: { type: 'integer' },
    low: { type: 'integer' },
  },
} as const;

const projectProperties = {
  id: { type: 'integer' },
  name: { type: 'string' },
  createdAt: { type: 'string', format: 'date-time' },
  scanCount: { type: 'integer' },
  lastScannedAt: { type: ['string', 'null'], format: 'date-time' },
  latestScore: { type: ['integer', 'null'], description: '가장 최근 완료 스캔의 점수' },
  previousScore: { type: ['integer', 'null'], description: '그 직전 완료 스캔의 점수' },
  recentScores: {
    type: 'array',
    items: { type: 'integer' },
    description: `최근 완료 스캔 ${RECENT_SCORES}개의 점수 (오래된 순)`,
  },
} as const;

const projectSchema = { type: 'object', properties: projectProperties } as const;

const projectDetailSchema = {
  type: 'object',
  properties: {
    ...projectProperties,
    trend: {
      type: 'array',
      description: `완료 스캔별 점수·심각도 개수 (오래된 순, 최근 ${TREND_LIMIT}개)`,
      items: {
        type: 'object',
        properties: {
          scanId: { type: 'integer' },
          name: { type: 'string' },
          score: { type: 'integer' },
          counts: countsSchema,
          finishedAt: { type: 'string', format: 'date-time' },
        },
      },
    },
    ruleChanges: {
      type: 'array',
      description: '최근 스캔과 직전 스캔의 규칙별 취약점 수 (AI 오탐·오탐 신고 제외)',
      items: {
        type: 'object',
        properties: {
          ruleCode: { type: 'string' },
          ruleName: { type: 'string' },
          latest: { type: 'integer' },
          previous: { type: 'integer' },
        },
      },
    },
  },
} as const;

const toProject = (row: ProjectRow) => {
  const scores = row.recent_scores ?? [];
  return {
    id: row.id,
    name: row.name,
    createdAt: toIso(row.created_at),
    scanCount: row.scan_count,
    lastScannedAt: toIso(row.last_scanned_at),
    latestScore: scores.at(-1) ?? null,
    previousScore: scores.length > 1 ? (scores.at(-2) ?? null) : null,
    recentScores: scores,
  };
};

export const projectRoutes: FastifyPluginAsync<ProjectRouteOptions> = async (app, { db }) => {
  app.get<{ Querystring: { page?: number; size?: number } }>(
    '/projects',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['프로젝트'],
        summary: '내 프로젝트 목록 (최근 점수·변화)',
        description: `업로드 때 projectName 으로 묶은 프로젝트마다 스캔 수·마지막 스캔 시각·최근 완료 스캔 ${RECENT_SCORES}개의 점수를 돌려준다. 최근에 스캔한 순.`,
        security: bearerAuth,
        querystring: { type: 'object', additionalProperties: false, properties: { ...pagingQuerySchema } },
        response: {
          200: { type: 'object', properties: { data: { type: 'array', items: projectSchema }, meta: pageMetaSchema } },
          ...errorResponses(400, 401),
        },
      },
    },
    async (request) => {
      const paging = toPaging(request.query);
      const [{ rows }, count] = await Promise.all([
        db.query<ProjectRow>(
          `SELECT * FROM (${PROJECT_SELECT} WHERE p.user_id = $1) x
            ORDER BY last_scanned_at DESC NULLS LAST, id DESC
            LIMIT $2 OFFSET $3`,
          [request.userId, paging.size, paging.offset],
        ),
        db.query<{ total: number }>('SELECT COUNT(*)::int AS total FROM projects WHERE user_id = $1', [request.userId]),
      ]);
      return paged(rows.map(toProject), { page: paging.page, size: paging.size, total: count.rows[0]?.total ?? 0 });
    },
  );

  app.get<{ Params: { projectId: number } }>(
    '/projects/:projectId',
    {
      preHandler: app.authenticate,
      schema: {
        tags: ['프로젝트'],
        summary: '프로젝트 추이: 스캔별 점수·심각도, 직전 스캔 대비 규칙별 변화',
        description: `완료 스캔별 점수·심각도 개수(최근 ${TREND_LIMIT}개, 오래된 순)와 가장 최근 스캔·직전 스캔의 규칙별 취약점 수(AI 오탐 판정·오탐 신고 제외)를 돌려준다. 다른 사용자의 프로젝트는 404.`,
        security: bearerAuth,
        params: idParam('projectId'),
        response: {
          200: { type: 'object', properties: { data: projectDetailSchema } },
          ...errorResponses(401, 404),
        },
      },
    },
    async (request) => {
      const { rows } = await db.query<ProjectRow>(`${PROJECT_SELECT} WHERE p.id = $1 AND p.user_id = $2`, [
        request.params.projectId,
        request.userId,
      ]);
      const project = rows[0];
      if (!project) throw notFound('프로젝트');

      const trend = (
        await db.query<TrendRow>(
          `SELECT id, name, score, critical_count, high_count, medium_count, low_count, finished_at
             FROM scans
            WHERE project_id = $1 AND status = 'COMPLETED'
            ORDER BY finished_at DESC, id DESC
            LIMIT ${TREND_LIMIT}`,
          [project.id],
        )
      ).rows.reverse();

      const latest = trend.at(-1)?.id ?? null;
      const previous = trend.length > 1 ? (trend.at(-2)?.id ?? null) : null;
      const changes = latest
        ? (
            await db.query<{ rule_code: string; latest: number; previous: number }>(
              `SELECT rule_code,
                      COUNT(*) FILTER (WHERE scan_id = $1)::int AS latest,
                      COUNT(*) FILTER (WHERE scan_id = $2)::int AS previous
                 FROM vulnerabilities
                WHERE scan_id = ANY($3::bigint[]) AND ai_verdict <> 'REJECTED' AND status = 'OPEN'
                GROUP BY rule_code
                ORDER BY latest DESC, previous DESC, rule_code`,
              [latest, previous, [latest, previous].filter((id) => id !== null)],
            )
          ).rows
        : [];

      return ok({
        ...toProject(project),
        trend: trend.map((row) => ({
          scanId: row.id,
          name: row.name,
          score: row.score,
          counts: { critical: row.critical_count, high: row.high_count, medium: row.medium_count, low: row.low_count },
          finishedAt: toIso(row.finished_at),
        })),
        ruleChanges: changes.map((row) => ({
          ruleCode: row.rule_code,
          ruleName: findRule(row.rule_code)?.name ?? row.rule_code,
          latest: row.latest,
          previous: row.previous,
        })),
      });
    },
  );
};
