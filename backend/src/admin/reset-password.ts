/**
 * 관리자용 비밀번호 초기화 — 명령줄 전용 (HTTP 라우트로 노출하지 않는다).
 * 아이디(가입 이메일)·비밀번호를 잊은 사용자를 위해, 메일 발송 기능 대신 관리자가 임시 비밀번호를 만들어 직접 전달한다.
 *
 *   운영(서버): dc exec api node dist/admin/reset-password.js <사용자이메일>   (docs/DEPLOY.md)
 *   로컬:       npm run reset-password -- <사용자이메일>
 *
 * - 새 비밀번호는 가입과 같은 scrypt 해시로만 저장하고, 임시 비밀번호 평문은 터미널에 한 번만 출력한다 (로그·DB 에 남기지 않음).
 * - 그 계정의 Refresh Token 을 모두 폐기해 모든 기기의 로그인 유지를 끊는다.
 * - 이메일 목록이나 가입 여부를 훑어보는 기능은 두지 않는다 (없는 계정이면 종료 코드 1).
 */
import { randomBytes } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { loadDotEnv } from '../config.js';
import { createPool, type Db, withTransaction } from '../db/pool.js';
import { hashPassword } from '../lib/password.js';

export class AccountNotFoundError extends Error {
  constructor() {
    super('해당 이메일로 가입한 계정이 없습니다');
    this.name = 'AccountNotFoundError';
  }
}

/** 임시 비밀번호: 무작위 18바이트를 base64url 로 (24자, 가입 규칙 8~128자 충족) */
export const generateTemporaryPassword = (): string => randomBytes(18).toString('base64url');

export interface ResetResult {
  userId: number;
  temporaryPassword: string;
  /** 폐기한 Refresh Token 수 */
  revokedTokens: number;
}

/** 이메일(대소문자·앞뒤 공백 무시, 로그인과 같은 기준)의 비밀번호를 임시 비밀번호로 바꾸고 Refresh Token 을 모두 폐기한다. */
export async function resetPassword(db: Db, email: string): Promise<ResetResult> {
  const normalized = email.trim().toLowerCase();
  const temporaryPassword = generateTemporaryPassword();
  const passwordHash = await hashPassword(temporaryPassword);
  return withTransaction(db, async (client) => {
    const { rows } = await client.query<{ id: number }>(
      'UPDATE users SET password_hash = $2 WHERE lower(email) = $1 RETURNING id',
      [normalized, passwordHash],
    );
    const user = rows[0];
    if (!user) throw new AccountNotFoundError();
    const revoked = await client.query(
      'UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL',
      [user.id],
    );
    return { userId: user.id, temporaryPassword, revokedTokens: revoked.rowCount ?? 0 };
  });
}

export interface CliDeps {
  /** 없으면 환경 변수 DATABASE_URL (로컬은 .env) */
  databaseUrl?: string;
  out?: (line: string) => void;
  err?: (line: string) => void;
}

const USAGE =
  '사용법: node dist/admin/reset-password.js <사용자이메일>   (로컬: npm run reset-password -- <사용자이메일>)';

/** 명령줄 실행. 종료 코드: 0 성공 · 1 계정 없음·실패 · 2 사용법 오류 */
export async function runResetPasswordCli(args: string[], deps: CliDeps = {}): Promise<number> {
  const out = deps.out ?? ((line: string) => process.stdout.write(`${line}\n`));
  const err = deps.err ?? ((line: string) => process.stderr.write(`${line}\n`));
  const email = args[0]?.trim().toLowerCase() ?? '';
  if (args.length !== 1 || !/^[^\s@]+@[^\s@]+$/.test(email)) {
    err(USAGE);
    return 2;
  }
  if (!deps.databaseUrl) loadDotEnv();
  const databaseUrl = deps.databaseUrl ?? process.env.DATABASE_URL;
  if (!databaseUrl) {
    err('DATABASE_URL 이 설정되지 않았습니다');
    return 1;
  }

  const db = createPool(databaseUrl);
  try {
    const result = await resetPassword(db, email);
    out(`비밀번호를 초기화했습니다: ${email}`);
    out(`임시 비밀번호 (다시 볼 수 없으니 지금 사용자에게 전달하세요): ${result.temporaryPassword}`);
    out(
      `이 계정의 로그인 유지(Refresh Token) ${result.revokedTokens}개를 폐기했습니다. 이미 발급된 Access Token 은 만료(기본 15분)까지 유효합니다.`,
    );
    return 0;
  } catch (error) {
    if (error instanceof AccountNotFoundError) {
      err(error.message);
      return 1;
    }
    // 내부 예외 메시지(연결 문자열 등)는 출력하지 않고 종류만 알린다.
    const code = (error as { code?: unknown }).code;
    err(
      `비밀번호를 초기화하지 못했습니다 (${typeof code === 'string' ? code : error instanceof Error ? error.name : 'Error'})`,
    );
    return 1;
  } finally {
    await db.end();
  }
}

// node dist/admin/reset-password.js <이메일> 로 직접 실행했을 때만 동작한다 (테스트·로컬 래퍼가 import 할 때는 실행하지 않음).
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = await runResetPasswordCli(process.argv.slice(2));
}
