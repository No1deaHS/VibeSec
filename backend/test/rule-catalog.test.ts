import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { serializeRuleCatalog } from '../src/scanner/rules.js';

describe('프런트엔드 규칙 카탈로그', () => {
  it('frontend/src/generated/rules.json 이 규칙과 같다 (다르면 npm run export:rules)', () => {
    const generated = readFileSync(new URL('../../frontend/src/generated/rules.json', import.meta.url), 'utf8');
    // Windows 체크아웃(core.autocrlf)이 줄바꿈을 CRLF 로 바꿔도 내용만 비교한다
    expect(generated.replace(/\r\n/g, '\n')).toBe(serializeRuleCatalog());
  });
});
