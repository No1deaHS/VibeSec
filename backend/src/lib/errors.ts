export type ErrorCode =
  | 'VALIDATION_ERROR'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'PAYLOAD_TOO_LARGE'
  | 'RATE_LIMITED'
  | 'UPSTREAM_ERROR'
  | 'INTERNAL_ERROR';

/** API 오류 응답 { error: { code, message } } 로 변환되는 예외 */
export class AppError extends Error {
  constructor(
    readonly statusCode: number,
    readonly code: ErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'AppError';
  }
}

export const validationError = (message: string) => new AppError(400, 'VALIDATION_ERROR', message);
export const unauthorized = (message = '인증이 필요합니다') => new AppError(401, 'UNAUTHORIZED', message);
export const notFound = (resource: string) => new AppError(404, 'NOT_FOUND', `${resource}을(를) 찾을 수 없습니다`);
export const conflict = (message: string) => new AppError(409, 'CONFLICT', message);
/** 외부 서비스(GitHub 등) 오류 */
export const upstreamError = (message: string) => new AppError(502, 'UPSTREAM_ERROR', message);

/** HTTP 상태 코드 → 공통 오류 코드 (프레임워크·플러그인이 던진 오류용) */
export function codeForStatus(status: number): ErrorCode {
  switch (status) {
    case 400:
    case 415:
    case 422:
      return 'VALIDATION_ERROR';
    case 401:
      return 'UNAUTHORIZED';
    case 403:
      return 'FORBIDDEN';
    case 404:
      return 'NOT_FOUND';
    case 409:
      return 'CONFLICT';
    case 413:
      return 'PAYLOAD_TOO_LARGE';
    case 429:
      return 'RATE_LIMITED';
    case 502:
      return 'UPSTREAM_ERROR';
    default:
      return 'INTERNAL_ERROR';
  }
}
