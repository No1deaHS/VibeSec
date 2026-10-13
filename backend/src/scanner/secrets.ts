/**
 * 하드코딩 시크릿 탐지(패턴 매칭)와 마스킹.
 * - 형식이 명확한 토큰(AWS, GitHub, Stripe ...)은 모든 파일에서 정규식으로 찾는다.
 * - "이름이 민감한 키 = 리터럴" 형태는 JS/TS 는 AST(analyzer.ts), 그 밖의 파일은 줄 단위 정규식으로 찾는다.
 */

export interface SecretMatch {
  line: number; // 1-based
  startCol: number; // 1-based
  endCol: number; // 1-based, exclusive
  label: string;
}

interface TokenPattern {
  label: string;
  regex: RegExp;
}

const TOKEN_PATTERNS: readonly TokenPattern[] = [
  { label: 'AWS Access Key ID', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { label: 'GitHub 토큰', regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/g },
  { label: 'Slack 토큰', regex: /\bxox[abprs]-[A-Za-z0-9-]{10,200}/g },
  { label: 'Stripe 비밀 키', regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,200}\b/g },
  { label: 'Google API Key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { label: 'Anthropic API Key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,300}/g },
  { label: 'OpenAI API Key', regex: /\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{32,300}/g },
  {
    label: '개인 키(PEM)',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
  },
];

const PLACEHOLDER_PASSWORDS = new Set(['pass', 'password', 'passwd', 'pwd', 'pw', 'secret', 'user', 'test']);

/** 접속 URL 안의 비밀번호: postgres://user:pass@host, redis://:pass@host (사용자명 생략 허용) */
const CREDENTIAL_URL =
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql):\/\/[^\s:@/'"`]*:([^\s@/'"`]{3,})@/g;

/** 민감한 이름: 접미사 기준 (passwordHash, tokenType 등은 제외됨) */
export const SENSITIVE_NAME =
  /(?:password|passwd|passphrase|pwd|secret|secret[_-]?key|api[_-]?key|apikey|access[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|bearer[_-]?token|token|credentials?|client[_-]?secret)$/i;

const PLACEHOLDER_HINTS = [
  'your_',
  'your-',
  'yourkey',
  'changeme',
  'change_me',
  'change-me',
  'example',
  'placeholder',
  'dummy',
  'sample',
  'xxxx',
  'replace',
  'redacted',
  'process.env',
  'os.environ',
  'getenv',
  '${',
  '{{',
  '<',
  '%(',
];

/** 리터럴 값이 실제 시크릿처럼 보이는지 (자리표시자·경로·URL·문장은 제외) */
export function isLikelySecretValue(value: string): boolean {
  const v = value.trim();
  if (v.length < 8 || v.length > 500) return false;
  const lower = v.toLowerCase();
  if (PLACEHOLDER_HINTS.some((hint) => lower.includes(hint))) return false;
  if (/^(?:true|false|null|undefined|none|password|secret|token)$/i.test(v)) return false;
  if (/^(.)\1+$/.test(v)) return false; // aaaaaaaa, ********
  if (/\s/.test(v)) return false; // 문장·메시지
  // 번역 문구처럼 영문 밖 글자가 많은 값은 자연어다 (태국어·일본어는 띄어쓰기가 없어 위 검사로 걸러지지 않음).
  const chars = [...v];
  if (chars.filter((c) => /\P{ASCII}/u.test(c)).length >= Math.max(2, chars.length * 0.3)) return false;
  if (/^(?:https?:\/\/|\/|\.\/|\.\.\/|[a-z]:\\)/i.test(v)) return false; // URL·경로
  if (/[()[\]]/.test(v)) return false; // 함수 호출·인덱싱 표현식
  const hasLetter = /[A-Za-z]/.test(v);
  const hasDigitOrSymbol = /[\d!@#$%^&*_+=\-.~]/.test(v);
  return v.length >= 12 || (hasLetter && hasDigitOrSymbol);
}

export function maskValue(value: string): string {
  if (value.length <= 4) return '****';
  return value.slice(0, 4) + '*'.repeat(Math.min(value.length - 4, 12));
}

function lineStarts(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return starts;
}

function positionOf(starts: number[], index: number): { line: number; col: number } {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((starts[mid] ?? 0) <= index) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, col: index - (starts[lo] ?? 0) + 1 };
}

/** 형식이 명확한 토큰·접속 URL 비밀번호 탐지 (모든 언어) */
export function scanSecretTokens(text: string): SecretMatch[] {
  const starts = lineStarts(text);
  const matches: SecretMatch[] = [];
  const taken: Array<[number, number]> = [];
  const overlaps = (s: number, e: number) => taken.some(([a, b]) => s < b && e > a);

  for (const { label, regex } of TOKEN_PATTERNS) {
    for (const m of text.matchAll(regex)) {
      const start = m.index ?? 0;
      const end = start + m[0].length;
      if (overlaps(start, end)) continue;
      taken.push([start, end]);
      const pos = positionOf(starts, start);
      matches.push({ line: pos.line, startCol: pos.col, endCol: pos.col + m[0].length, label });
    }
  }
  for (const m of text.matchAll(CREDENTIAL_URL)) {
    const password = m[1] ?? '';
    if (PLACEHOLDER_HINTS.some((hint) => password.toLowerCase().includes(hint)) || /^\$|^\*+$/.test(password)) continue;
    // 문서·주석의 예시(postgres://user:pass@host)는 제외
    if (PLACEHOLDER_PASSWORDS.has(password.toLowerCase())) continue;
    const start = m.index ?? 0;
    const pos = positionOf(starts, start);
    matches.push({ line: pos.line, startCol: pos.col, endCol: pos.col + m[0].length, label: '접속 URL 내 비밀번호' });
  }
  return matches;
}

/** .env·YAML·JSON·Python 등 비 JS 파일의 "민감한 키 = 값" 탐지 */
const ASSIGNMENT_LINE =
  /^\s*(?:export\s+)?["']?([A-Za-z_][A-Za-z0-9_.-]*)["']?\s*[:=]\s*["']?([^"'\s#,;]+)["']?\s*[,;]?\s*(?:#.*)?$/;

export function scanSecretAssignmentsText(text: string): SecretMatch[] {
  const matches: SecretMatch[] = [];
  text.split(/\r?\n/).forEach((line, index) => {
    const m = ASSIGNMENT_LINE.exec(line);
    if (!m) return;
    const key = (m[1] ?? '').split('.').pop() ?? '';
    const value = m[2] ?? '';
    if (!SENSITIVE_NAME.test(key) || !isLikelySecretValue(value)) return;
    const col = line.indexOf(value) + 1;
    matches.push({ line: index + 1, startCol: col, endCol: col + value.length, label: `하드코딩된 ${key}` });
  });
  return matches;
}

// 앞의 lookbehind 로 식별자 중간에서 매칭을 다시 시작하지 않게 해 긴 식별자에서의 이차 시간 역추적을 막는다.
const INLINE_ASSIGNMENT = /(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,200})(["']?\s*[:=]\s*["'`])([^"'`\n]{8,500})(["'`])/g;
// .env·YAML·properties 처럼 따옴표 없는 줄 단위 "키=값" / "키: 값" (줄 시작 기준이라 역추적이 선형)
const UNQUOTED_ASSIGNMENT =
  /^([ \t]*(?:export[ \t]+)?)([A-Za-z_][A-Za-z0-9_.-]{0,200})([ \t]*[:=][ \t]*)([^\s"'`#,;]{8,500})/gm;

/** 스니펫·AI 전송용 텍스트에서 시크릿 값을 가린다. */
export function maskSecrets(text: string): string {
  let masked = text;
  for (const { regex } of TOKEN_PATTERNS) {
    masked = masked.replace(regex, (token) => maskValue(token));
  }
  masked = masked.replace(CREDENTIAL_URL, (url, password: string) => url.replace(`:${password}@`, ':****@'));
  masked = masked.replace(INLINE_ASSIGNMENT, (whole, key: string, sep: string, value: string, quote: string) => {
    const name = key.split('.').pop() ?? key;
    if (!SENSITIVE_NAME.test(name) || !isLikelySecretValue(value)) return whole;
    return `${key}${sep}${maskValue(value)}${quote}`;
  });
  masked = masked.replace(UNQUOTED_ASSIGNMENT, (whole, indent: string, key: string, sep: string, value: string) => {
    const name = key.split('.').pop() ?? key;
    if (!SENSITIVE_NAME.test(name) || !isLikelySecretValue(value)) return whole;
    return `${indent}${key}${sep}${maskValue(value)}`;
  });
  return masked;
}
