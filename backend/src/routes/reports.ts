/**
 * 보고서 다운로드: 완료된 스캔을 사람이 읽는 HTML 또는 표준 SARIF 파일로 받는다.
 */
import type { FastifyPluginAsync } from 'fastify';
import type { Db } from '../db/pool.js';
import { conflict } from '../lib/errors.js';
import { errorResponses, idParam } from '../lib/http.js';
import { bearerAuth } from '../plugins/auth.js';
import { loadReportData } from '../report/data.js';
import { toHtmlReport } from '../report/html.js';
import { toSarif } from '../report/sarif.js';

export interface ReportRouteOptions {
  db: Db;
}

const FORMATS = {
  html: { contentType: 'text/html; charset=utf-8', extension: 'html' },
  sarif: { contentType: 'application/sarif+json; charset=utf-8', extension: 'sarif' },
} as const;

/**
 * 첨부 파일 이름: 영문 대체 이름 + 스캔 이름을 담은 RFC 5987 이름 (한글 이름도 깨지지 않게).
 * 경로 구분자·제어 문자처럼 파일 이름에 쓸 수 없는 글자는 _ 로 바꾼다.
 */
export function contentDisposition(scanId: number, scanName: string, extension: string): string {
  const safeName = scanName
    // biome-ignore lint/suspicious/noControlCharactersInRegex: 파일 이름에 쓸 수 없는 제어 문자 제거가 목적
    .replace(/[\\/:*?"<>|\u0000-\u001f\u007f]+/g, '_')
    .trim()
    .slice(0, 60);
  const ascii = `vibesec-scan-${scanId}.${extension}`;
  const named = `vibesec-${safeName || 'scan'}-${scanId}.${extension}`;
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(named)}`;
}

export const reportRoutes: FastifyPluginAsync<ReportRouteOptions> = async (app, { db }) => {
  app.get<{ Params: { scanId: number }; Querystring: { format?: keyof typeof FORMATS } }>(
    '/scans/:scanId/report',
    {
      preHandler: app.authenticate,
      config: { rateLimit: { max: 30, timeWindow: '1 minute' } },
      schema: {
        tags: ['스캔'],
        summary: '보고서 다운로드 (HTML·SARIF)',
        description:
          '완료된 스캔을 첨부 파일로 내려 준다. html: 요약·OWASP 집계·취약점 상세·추천 코드가 담긴 단일 HTML (브라우저 인쇄로 PDF 저장 가능). sarif: SARIF 2.1.0 — GitHub Code Scanning 업로드·VS Code SARIF Viewer 용, 오탐 판정 항목은 suppressions, 유효한 추천 코드는 fixes 로 담는다. 비밀번호·키 값은 가려진 상태로 들어간다.',
        security: bearerAuth,
        params: idParam('scanId'),
        querystring: {
          type: 'object',
          additionalProperties: false,
          properties: { format: { type: 'string', enum: Object.keys(FORMATS), default: 'html' } },
        },
        response: errorResponses(400, 401, 404, 409, 429),
      },
    },
    async (request, reply) => {
      const data = await loadReportData(db, request.params.scanId, request.userId);
      if (data.scan.status !== 'COMPLETED') throw conflict('분석이 끝난 스캔만 보고서를 만들 수 있습니다');
      const format = FORMATS[request.query.format ?? 'html'];
      const body = format === FORMATS.sarif ? JSON.stringify(toSarif(data), null, 2) : toHtmlReport(data);
      return reply
        .header('Content-Disposition', contentDisposition(data.scan.id, data.scan.name, format.extension))
        .type(format.contentType)
        .send(body);
    },
  );
};
