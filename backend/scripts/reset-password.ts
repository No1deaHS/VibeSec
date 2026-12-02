/**
 * 관리자용 비밀번호 초기화 (로컬): npm run reset-password -- <사용자이메일>
 * 본체는 src/admin/reset-password.ts 이다. 운영 이미지에는 scripts 가 들어가지 않으므로,
 * 서버에서는 빌드된 dist/admin/reset-password.js 를 실행한다 (docs/DEPLOY.md "비밀번호 초기화").
 */
import { runResetPasswordCli } from '../src/admin/reset-password.js';

process.exitCode = await runResetPasswordCli(process.argv.slice(2));
