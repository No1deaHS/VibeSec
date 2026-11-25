import type { FastifyPluginAsync } from 'fastify';
import { notFound } from '../lib/errors.js';
import { errorResponses, ok } from '../lib/http.js';
import { findRule, RULES, type Rule, toPublicRule as toRule } from '../scanner/rules.js';

const ruleProperties = {
  code: { type: 'string' },
  name: { type: 'string' },
  owasp: { type: 'string' },
  owaspName: { type: 'string' },
  cwe: { type: 'string' },
  severity: { type: 'string' },
  languages: { type: 'array', items: { type: 'string' } },
  description: { type: 'string' },
} as const;

/** 탐지 규칙·개선 가이드 (공개 정보라 인증 없이 조회) */
export const ruleRoutes: FastifyPluginAsync = async (app) => {
  app.get<{ Querystring: { owasp?: string; language?: string } }>(
    '/rules',
    {
      schema: {
        tags: ['가이드'],
        summary: '탐지 규칙 목록 (OWASP·CWE 매핑)',
        description:
          '코드 규칙과 의존성 규칙의 코드·이름·OWASP Top 10 2021 분류·CWE·기본 심각도·대상 언어를 돌려준다. owasp(A01~A10)·language 로 거른다. 공개 정보라 인증 없이 조회한다.',
        querystring: {
          type: 'object',
          additionalProperties: false,
          properties: {
            owasp: { type: 'string', pattern: '^A(0[1-9]|10)$' },
            language: { type: 'string', enum: ['javascript', 'typescript', 'html', 'text'] },
          },
        },
        response: {
          200: {
            type: 'object',
            properties: { data: { type: 'array', items: { type: 'object', properties: ruleProperties } } },
          },
          ...errorResponses(400),
        },
      },
    },
    async (request) => {
      const { owasp, language } = request.query;
      const rules = RULES.filter(
        (r) =>
          (!owasp || r.owasp === owasp) && (!language || r.languages.includes(language as Rule['languages'][number])),
      );
      return ok(rules.map(toRule));
    },
  );

  app.get<{ Params: { ruleCode: string } }>(
    '/rules/:ruleCode',
    {
      schema: {
        tags: ['가이드'],
        summary: '규칙 상세·개선 가이드 (Markdown)',
        description:
          '규칙 정보와 개선 가이드(guideMd: 위험 시나리오·취약한 코드·안전한 코드·체크리스트 Markdown)를 돌려준다. 공개 정보라 인증 없이 조회한다. 없는 규칙은 404.',
        params: {
          type: 'object',
          required: ['ruleCode'],
          properties: { ruleCode: { type: 'string', pattern: '^VS-[A-Z]{2,20}(-[A-Z]{2,20}){0,2}$' } },
        },
        response: {
          200: {
            type: 'object',
            properties: { data: { type: 'object', properties: { ...ruleProperties, guideMd: { type: 'string' } } } },
          },
          ...errorResponses(400, 404),
        },
      },
    },
    async (request) => {
      const rule = findRule(request.params.ruleCode);
      if (!rule) throw notFound('규칙');
      return ok({ ...toRule(rule), guideMd: rule.guideMd });
    },
  );
};
