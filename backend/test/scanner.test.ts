import { describe, expect, it } from 'vitest';
import { BENCHMARK_CASES } from '../src/benchmark/cases.js';
import { detects, evaluateBenchmark } from '../src/benchmark/evaluate.js';
import { computeScore } from '../src/pipeline/scoring.js';
import { normalizeUploadPath } from '../src/routes/scans.js';
import { analyzeSource } from '../src/scanner/analyzer.js';
import { classifyFile } from '../src/scanner/languages.js';
import { isLikelySecretValue, maskSecrets } from '../src/scanner/secrets.js';
import { extractContext } from '../src/scanner/snippet.js';

describe('탐지 정확도 벤치마크 (규칙 12종 × 취약 5 + 안전 5)', () => {
  it.each(BENCHMARK_CASES.map((c) => [c.id, c] as const))('%s', (_id, testCase) => {
    expect(detects(testCase)).toBe(testCase.expected === 'vulnerable');
  });

  it('성과 기준: 10종 이상 탐지, Precision·Recall 80% 이상', () => {
    const report = evaluateBenchmark();
    expect(report.rulesCovered).toBeGreaterThanOrEqual(10);
    expect(report.total.precision).toBeGreaterThanOrEqual(0.8);
    expect(report.total.recall).toBeGreaterThanOrEqual(0.8);
  });
});

describe('분석기', () => {
  it('취약 위치를 1부터 시작하는 줄·열 범위로 돌려준다', () => {
    const code = ['const id = req.query.id;', 'db.query("SELECT * FROM t WHERE id = " + id);'].join('\n');
    const [finding] = analyzeSource('a.js', code, 'javascript').findings;
    expect(finding).toMatchObject({ ruleCode: 'VS-SQLI', startLine: 2, endLine: 2, startCol: 1, confidence: 'HIGH' });
  });

  it('자체 점검에서 나온 오탐: 모듈명 매핑·주석 속 예시 URL 은 시크릿이 아니다', () => {
    const code = [
      '/** 접속 URL 예: postgres://user:pass@host */',
      "const MODULES = { jsonwebtoken: 'jsonwebtoken', apiToken: 'api-token' };",
    ].join('\n');
    expect(analyzeSource('a.ts', code, 'typescript').findings).toEqual([]);
    // 진짜 비밀번호가 든 URL 은 계속 탐지
    const real = analyzeSource('b.ts', "const url = 'postgres://admin:Xk9mQ2vL7p@db:5432/app';", 'typescript');
    expect(real.findings.map((f) => f.ruleCode)).toEqual(['VS-SECRET']);
  });

  it('구문 오류 파일은 실패 사유를 남기고 시크릿 패턴 검사는 계속한다', () => {
    const token = ['gh', 'p_', 'A'.repeat(36)].join('');
    const result = analyzeSource('broken.js', `const = ;\nconst t = "${token}";`, 'javascript');
    expect(result.parseError).toMatch(/구문 분석 실패/);
    expect(result.findings.map((f) => f.ruleCode)).toEqual(['VS-SECRET']);
  });

  it('.ts 파일의 <T> 형 변환을 JSX 로 오인하지 않는다', () => {
    const result = analyzeSource('a.ts', 'const n = <number>value;\nexport default n;', 'typescript');
    expect(result.parseError).toBeNull();
  });
});

describe('시크릿 마스킹', () => {
  it('비밀번호 리터럴과 토큰 값을 가린다', () => {
    const token = ['sk', '_live_', 'Q'.repeat(24)].join('');
    const masked = maskSecrets(`const DB_PASSWORD = 'Tr0ub4dor&3x!';\nconst key = "${token}";`);
    expect(masked).not.toContain('Tr0ub4dor&3x!');
    expect(masked).not.toContain(token);
    expect(masked).toContain("DB_PASSWORD = 'Tr0u*");
  });

  it('접속 URL 의 비밀번호를 가린다', () => {
    expect(maskSecrets('postgres://admin:hunter22pw@db:5432/app')).toBe('postgres://admin:****@db:5432/app');
  });

  it('AI 로 보내는 문맥에도 마스킹이 적용된다', () => {
    const context = extractContext("const apiKey = 'AbCdEf123456XyZ';\nfoo();", 1, 1);
    expect(context).not.toContain('AbCdEf123456XyZ');
  });

  it('.env·YAML 처럼 따옴표 없는 값과 사용자명 없는 접속 URL 도 가린다', () => {
    // 프로젝트 폴더를 통째로 스캔했을 때 .env 값이 마스킹되지 않고 AI 로 전송되던 문제의 회귀 테스트 (가짜 값)
    const secrets = ['Fake9PgPassw0rdXyz', 'Fake7RedisPassQwe', '0123456789abcdef0123456789abcdef'];
    const env = [
      `POSTGRES_PASSWORD=${secrets[0]}`,
      `export REDIS_PASSWORD=${secrets[1]}`,
      `REDIS_URL=redis://:${secrets[1]}@127.0.0.1:6379/0`,
      `jwt_secret: ${secrets[2]}`,
      'NODE_ENV=development',
    ].join('\n');
    const context = extractContext(env, 1, 1);
    for (const value of secrets) expect(context).not.toContain(value);
    expect(context).toContain('NODE_ENV=development');
  });

  it.each([
    'your-api-key-here',
    'changeme',
    '********',
    'process.env.SECRET',
    'short',
  ])('자리표시자 "%s" 는 시크릿이 아니다', (value) => {
    expect(isLikelySecretValue(value)).toBe(false);
  });
});

describe('업로드 파일 분류·경로 검증', () => {
  it.each([
    ['src/app.ts', 'typescript'],
    ['web/App.jsx', 'javascript'],
    ['.env', 'text'],
    ['config/.env.production', 'text'],
    ['deploy/values.yml', 'text'],
  ])('%s → %s', (path, language) => {
    expect(classifyFile(path).language).toBe(language);
  });

  it.each([
    'node_modules/lodash/index.js',
    'dist/bundle.js',
    'public/app.min.js',
    'package-lock.json',
    'logo.png',
  ])('%s 는 분석에서 제외한다', (path) => {
    const result = classifyFile(path);
    expect(result.language).toBeNull();
    expect(result.skipReason).toBeTruthy();
  });

  it.each([
    ['./src/a.js', 'src/a.js'],
    ['src\\routes\\a.js', 'src/routes/a.js'],
    ['/abs/a.js', 'abs/a.js'],
  ])('%s → %s', (raw, normalized) => {
    expect(normalizeUploadPath(raw)).toBe(normalized);
  });

  it.each([
    '../etc/passwd',
    'src/../../x.js',
    'C:/Windows/win.ini',
    'a//b.js',
    'bad\u0000.js',
    '',
  ])('"%s" 는 거부한다', (raw) => {
    expect(normalizeUploadPath(raw)).toBeNull();
  });
});

describe('보안 점수', () => {
  it('100 − (C×10 + H×5 + M×2 + L×0.5) 를 반올림한다', () => {
    expect(computeScore({ critical: 1, high: 2, medium: 3, low: 1 })).toBe(74);
    expect(computeScore({ critical: 0, high: 0, medium: 0, low: 0 })).toBe(100);
  });

  it('최저 0점', () => {
    expect(computeScore({ critical: 20, high: 0, medium: 0, low: 0 })).toBe(0);
  });
});
