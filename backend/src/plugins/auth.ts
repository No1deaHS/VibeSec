import type { FastifyInstance, FastifyRequest } from 'fastify';
import { unauthorized } from '../lib/errors.js';
import type { JwtService } from '../lib/jwt.js';

declare module 'fastify' {
  interface FastifyRequest {
    userId: number;
  }
  interface FastifyInstance {
    authenticate: (request: FastifyRequest) => Promise<void>;
  }
}

/** Authorization: Bearer <token> 를 검증해 request.userId 를 채우는 preHandler */
export function registerAuth(app: FastifyInstance, jwt: JwtService): void {
  app.decorateRequest('userId', 0);
  app.decorate('authenticate', async (request: FastifyRequest) => {
    const header = request.headers.authorization;
    if (!header?.startsWith('Bearer ')) throw unauthorized('Authorization: Bearer 토큰이 필요합니다');
    try {
      request.userId = await jwt.verify(header.slice('Bearer '.length).trim());
    } catch {
      throw unauthorized('유효하지 않거나 만료된 토큰입니다');
    }
  });
}

/** OpenAPI 에 표시할 보안 요구 사항 */
export const bearerAuth = [{ bearerAuth: [] }];
