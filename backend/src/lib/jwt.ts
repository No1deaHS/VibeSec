import { jwtVerify, SignJWT } from 'jose';

const ISSUER = 'vibesec';
const AUDIENCE = 'vibesec-api';
const ALGORITHM = 'HS256';

const UNIT_SECONDS: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86_400 };

/** Access Token 발급·검증 (HS256, 알고리즘·발급자·대상 고정) */
export class JwtService {
  private readonly key: Uint8Array;
  readonly expiresInSeconds: number;

  constructor(
    secret: string,
    private readonly ttl: string,
  ) {
    this.key = new TextEncoder().encode(secret);
    const match = /^(\d+)([smhd])$/.exec(ttl);
    if (!match) throw new Error(`잘못된 JWT_TTL: ${ttl}`);
    this.expiresInSeconds = Number(match[1]) * (UNIT_SECONDS[match[2] ?? 's'] ?? 1);
  }

  sign(userId: number): Promise<string> {
    return new SignJWT({})
      .setProtectedHeader({ alg: ALGORITHM, typ: 'JWT' })
      .setSubject(String(userId))
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setIssuedAt()
      .setExpirationTime(this.ttl)
      .sign(this.key);
  }

  /** 유효하면 사용자 ID, 아니면 예외 */
  async verify(token: string): Promise<number> {
    const { payload } = await jwtVerify(token, this.key, {
      algorithms: [ALGORITHM],
      issuer: ISSUER,
      audience: AUDIENCE,
    });
    const userId = Number(payload.sub);
    if (!Number.isSafeInteger(userId) || userId <= 0) throw new Error('잘못된 subject');
    return userId;
  }
}
