/** 공통 응답 형식: 단건 { data }, 목록 { data, meta } */
export interface PageMeta {
  page: number;
  size: number;
  total: number;
}

export const ok = <T>(data: T) => ({ data });

export const paged = <T>(data: T[], meta: PageMeta) => ({ data, meta });

export interface Paging {
  page: number;
  size: number;
  offset: number;
}

export function toPaging(query: { page?: number; size?: number }): Paging {
  const page = query.page ?? 1;
  const size = query.size ?? 20;
  return { page, size, offset: (page - 1) * size };
}

export const toIso = (value: Date | null | undefined): string | null => (value ? value.toISOString() : null);

// ── OpenAPI 공통 스키마 ──────────────────────────────────
export const errorResponseSchema = {
  type: 'object',
  properties: {
    error: {
      type: 'object',
      properties: { code: { type: 'string' }, message: { type: 'string' } },
      required: ['code', 'message'],
    },
  },
} as const;

export const pageMetaSchema = {
  type: 'object',
  properties: { page: { type: 'integer' }, size: { type: 'integer' }, total: { type: 'integer' } },
  required: ['page', 'size', 'total'],
} as const;

export const pagingQuerySchema = {
  page: { type: 'integer', minimum: 1, maximum: 10_000, default: 1 },
  size: { type: 'integer', minimum: 1, maximum: 100, default: 20 },
} as const;

export const idParam = (name: string) =>
  ({
    type: 'object',
    properties: { [name]: { type: 'integer', minimum: 1 } },
    required: [name],
  }) as const;

/** 공통 오류 응답을 상태 코드별로 붙인다. */
export function errorResponses(...statuses: number[]) {
  return Object.fromEntries(statuses.map((s) => [s, errorResponseSchema]));
}
