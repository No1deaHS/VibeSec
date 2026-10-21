/**
 * 프런트엔드 보안 가이드(빌드 때 HTML 로 렌더링)가 쓰는 규칙 카탈로그를 생성한다: npm run export:rules
 * 규칙(src/scanner/rules.ts)을 바꾸면 다시 실행한다. 생성 파일이 최신이 아니면 테스트가 실패한다.
 */
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { RULES, serializeRuleCatalog } from '../src/scanner/rules.js';

const RULE_CATALOG_PATH = fileURLToPath(new URL('../../frontend/src/generated/rules.json', import.meta.url));

writeFileSync(RULE_CATALOG_PATH, serializeRuleCatalog());
console.log(`규칙 ${RULES.length}종을 썼습니다: ${RULE_CATALOG_PATH}`);
