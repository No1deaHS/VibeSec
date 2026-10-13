/**
 * Refresh Token: 무작위 32바이트 토큰을 httpOnly 쿠키로 주고, DB 에는 SHA-256 해시만 저장한다.
 * - 교체(rotation): 쓸 때마다 새 토큰을 발급하고 이전 토큰은 used_at 으로 표시한다.
 * - 재사용 감지: 이미 교체된 토큰이 유예 시간(동시 요청 대비) 뒤에 다시 오면 탈취로 보고 같은 로그인 묶음을 모두 폐기한다.
 */
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { type Db, type Queryable, withTransaction } from '../db/pool.js';
import { unauthorized } from './errors.js';

/** 두 탭이 거의 동시에 갱신해도 로그아웃되지 않도록, 방금 교체된 토큰은 이 시간 동안 Access Token 만 다시 준다. */
export const REUSE_GRACE_MS = 30_000;

const hash = (token: string) => createHash('sha256').update(token).digest('hex');

interface TokenRow {
  id: number;
  user_id: number;
  family_id: string;
  expires_at: Date;
  used_at: Date | null;
  revoked_at: Date | null;
}

export type RotateResult =
  | { kind: 'rotated'; userId: number; token: string }
  /** 유예 시간 안의 동시 요청: 쿠키는 이미 새 토큰이므로 Access Token 만 준다 */
  | { kind: 'grace'; userId: number };

export class RefreshTokenService {
  readonly ttlSeconds: number;

  constructor(
    private readonly db: Db,
    ttlDays: number,
  ) {
    this.ttlSeconds = ttlDays * 86_400;
  }

  /** 새 로그인(새 묶음) 또는 교체(같은 묶음)용 토큰을 만든다. */
  async issue(userId: number, familyId: string = randomUUID(), db: Queryable = this.db): Promise<string> {
    const token = randomBytes(32).toString('base64url');
    await db.query(
      `INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at)
       VALUES ($1, $2, $3, now() + make_interval(secs => $4))`,
      [userId, familyId, hash(token), this.ttlSeconds],
    );
    return token;
  }

  async rotate(token: string): Promise<RotateResult> {
    const outcome = await withTransaction(this.db, async (client) => {
      const { rows } = await client.query<TokenRow>(
        `SELECT id, user_id, family_id, expires_at, used_at, revoked_at
           FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE`,
        [hash(token)],
      );
      const row = rows[0];
      if (!row || row.revoked_at || row.expires_at.getTime() <= Date.now()) return { kind: 'invalid' as const };
      if (row.used_at) {
        if (Date.now() - row.used_at.getTime() <= REUSE_GRACE_MS)
          return { kind: 'grace' as const, userId: row.user_id };
        // 교체된 토큰의 재사용 = 탈취 의심: 같은 로그인에서 나온 토큰을 모두 폐기한다 (커밋한 뒤 401)
        await client.query('UPDATE refresh_tokens SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL', [
          row.family_id,
        ]);
        return { kind: 'reused' as const };
      }
      await client.query('UPDATE refresh_tokens SET used_at = now() WHERE id = $1', [row.id]);
      const next = await this.issue(row.user_id, row.family_id, client);
      return { kind: 'rotated' as const, userId: row.user_id, token: next };
    });
    if (outcome.kind === 'invalid' || outcome.kind === 'reused') {
      throw unauthorized('로그인이 만료되었습니다. 다시 로그인하세요');
    }
    return outcome;
  }

  /** 로그아웃: 이 토큰이 속한 로그인 묶음을 폐기한다 (다른 기기·브라우저 로그인은 유지). */
  async revoke(token: string): Promise<void> {
    await this.db.query(
      `UPDATE refresh_tokens SET revoked_at = now()
        WHERE revoked_at IS NULL
          AND family_id = (SELECT family_id FROM refresh_tokens WHERE token_hash = $1)`,
      [hash(token)],
    );
  }
}
