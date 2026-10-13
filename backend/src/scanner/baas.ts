/**
 * 바이브 코딩 스택(Next.js·Vite·Supabase·Firebase)에서 자주 생기는 설정 실수.
 * - VS-CLIENT-SECRET: 공개 접두사(NEXT_PUBLIC_·VITE_ 등)가 붙어 빌드할 때 값이 브라우저 번들에 들어가는 서버 전용 키
 * - VS-OPEN-ACCESS: 누구나 DB 를 읽고 쓰게 두는 접근 규칙 (Supabase RLS 미설정·true 정책, Firebase if true·테스트 모드)
 * 근거: Next.js 는 NEXT_PUBLIC_ 값을 빌드 때 번들에 인라인한다. Supabase 는 RLS 가 기본으로 꺼져 있고 secret·service_role
 * 키를 브라우저에 두지 말라고 한다. Firebase 는 if true 규칙을 프로덕션에 쓰지 말라고 한다.
 */
import type { Confidence, Finding } from './analyzer.js';
import { getRule, type RuleCode } from './rules.js';

/** 스캔 전체에서 모은 정보 (마이그레이션 파일이 여러 개일 때 다른 파일에서 RLS 를 켠 테이블) */
export interface ProjectContext {
  rlsTables?: ReadonlySet<string>;
}

// ── 위치 계산 (Babel 과 같은 줄 구분) ─────────────────────────

function lineStarts(text: string): number[] {
  const starts = [0];
  for (const m of text.matchAll(/\r\n?|[\n\p{Zl}\p{Zp}]/gu)) starts.push((m.index ?? 0) + m[0].length);
  return starts;
}

function positionAt(starts: number[], offset: number): { line: number; col: number } {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((starts[mid] ?? 0) <= offset) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, col: offset - (starts[lo] ?? 0) + 1 };
}

function finding(
  rule: RuleCode,
  starts: number[],
  from: number,
  to: number,
  confidence: Confidence,
  message: string,
): Finding {
  const start = positionAt(starts, from);
  const end = positionAt(starts, to);
  return {
    ruleCode: rule,
    severity: getRule(rule).severity,
    startLine: start.line,
    endLine: end.line,
    startCol: start.col,
    endCol: end.col,
    confidence,
    message,
  };
}

/** 줄바꿈만 남기고 공백으로 지운다 (위치 유지) */
const blank = (text: string) => text.replace(/[^\r\n]/g, ' ');

// ── VS-CLIENT-SECRET: 공개 접두사가 붙은 서버 전용 키 ─────────────

/** 빌드할 때 값이 브라우저 번들에 들어가는 환경 변수 접두사 (Next.js·Vite·CRA·Expo·Nuxt·Vue CLI·Gatsby·SvelteKit/Astro) */
const PUBLIC_PREFIX = /^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|VUE_APP_|GATSBY_|PUBLIC_)/;
/** 서버에만 있어야 하는 키 이름 */
const SERVER_ONLY_NAME =
  /SECRET|SERVICE_?ROLE|PRIVATE_?KEY|(?:^|_)(?:PASSWORD|PASSWD)$|DATABASE_URL|(?:^|_)DB_URL$|(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_GENERATIVE_AI|GROQ|MISTRAL|COHERE|DEEPSEEK|REPLICATE|PERPLEXITY|XAI|TOGETHER|FIREWORKS|HUGGINGFACE|HF|ELEVENLABS|RESEND|SENDGRID|TWILIO|GITHUB|SLACK|DISCORD|NOTION|AIRTABLE|PINECONE)_?(?:API_?)?(?:KEY|TOKEN)/;
/** 브라우저에 두도록 만든 키 (Supabase anon·publishable, Stripe publishable, reCAPTCHA site key 등) */
const PUBLIC_BY_DESIGN = /PUBLISHABLE|ANON_?KEY|SITE_?KEY|PUBLIC_?KEY/;

/** 공개 접두사가 붙은 서버 전용 키 이름인지 */
export function exposedSecretEnv(name: string): boolean {
  const upper = name.toUpperCase();
  const prefix = PUBLIC_PREFIX.exec(upper)?.[0];
  if (!prefix) return false;
  const rest = upper.slice(prefix.length);
  return SERVER_ONLY_NAME.test(rest) && !PUBLIC_BY_DESIGN.test(rest);
}

export const clientSecretMessage = (name: string) =>
  `${name} 은(는) 공개 접두사가 붙어 빌드할 때 값이 브라우저 번들에 그대로 들어갑니다. 방문자 누구나 키를 꺼내 쓸 수 있으니 접두사 없이 두고 서버(API 라우트·서버 함수)에서만 쓰세요.`;

const ENV_DEFINITION = /^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=/gm;

/** .env·.env.example 의 정의 (값이 비어 있는 견본이어도 이름 자체가 노출 설계라 탐지) */
function envFileFindings(content: string): Finding[] {
  const starts = lineStarts(content);
  const findings: Finding[] = [];
  for (const m of content.matchAll(ENV_DEFINITION)) {
    const name = m[1] ?? '';
    if (!exposedSecretEnv(name)) continue;
    const from = (m.index ?? 0) + m[0].indexOf(name);
    findings.push(finding('VS-CLIENT-SECRET', starts, from, from + name.length, 'HIGH', clientSecretMessage(name)));
  }
  return findings;
}

// ── VS-OPEN-ACCESS: Supabase(Postgres) RLS ─────────────────────

/** 주석과 '문자열'을 지운다 (위치 유지). "따옴표 식별자"는 남긴다. */
const cleanSql = (sql: string) => sql.replace(/--[^\r\n]*|\/\*[\s\S]*?\*\/|'(?:[^']|'')*'/g, blank);

const SQL_NAME = String.raw`((?:"[^"]+"|[A-Za-z_][\w$]*)(?:\s*\.\s*(?:"[^"]+"|[A-Za-z_][\w$]*))?)`;
const CREATE_TABLE = new RegExp(
  String.raw`\bcreate\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?${SQL_NAME}`,
  'gi',
);
const ROW_SECURITY = new RegExp(
  String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${SQL_NAME}\s+(enable|disable)\s+row\s+level\s+security`,
  'gi',
);
const CREATE_POLICY = new RegExp(String.raw`\bcreate\s+policy\s+(?:"[^"]*"|[\w$]+)\s+on\s+${SQL_NAME}([^;]*)`, 'gi');
/** Supabase 프로젝트의 SQL 인지 (MySQL 스키마 같은 일반 SQL 에는 RLS 개념이 없다) */
const SUPABASE_SQL = /row\s+level\s+security|create\s+policy|auth\.uid\s*\(|auth\.jwt\s*\(|\bauth\.users\b/i;

function tableKey(raw: string): string {
  const parts = raw.split('.').map((p) => p.trim().replace(/^"|"$/g, '').toLowerCase());
  return parts.length === 2 ? `${parts[0]}.${parts[1]}` : `public.${parts[0]}`;
}

/** 스캔의 모든 SQL 파일에서 RLS 를 켠 테이블 (schema.table) */
export function collectRlsTables(sqlFiles: string[]): Set<string> {
  const tables = new Set<string>();
  for (const sql of sqlFiles) {
    for (const m of cleanSql(sql).matchAll(ROW_SECURITY)) {
      if (m[2]?.toLowerCase() === 'enable') tables.add(tableKey(m[1] ?? ''));
    }
  }
  return tables;
}

const POLICY_ACTION: Record<string, string> = { all: '읽고 수정·삭제', update: '수정', delete: '삭제' };

function sqlAccessFindings(path: string, content: string, projectRls?: ReadonlySet<string>): Finding[] {
  const clean = cleanSql(content);
  const starts = lineStarts(content);
  const findings: Finding[] = [];
  const enabled = new Set(projectRls ?? []);

  for (const m of clean.matchAll(ROW_SECURITY)) {
    const table = tableKey(m[1] ?? '');
    if (m[2]?.toLowerCase() === 'enable') {
      enabled.add(table);
      continue;
    }
    const at = m.index ?? 0;
    findings.push(
      finding(
        'VS-OPEN-ACCESS',
        starts,
        at,
        at + m[0].length,
        'HIGH',
        `${table} 테이블의 RLS(Row Level Security)를 끕니다. Supabase 에서는 브라우저에 공개된 anon·publishable 키로 이 테이블을 누구나 읽고 쓸 수 있습니다.`,
      ),
    );
  }

  if (/(^|\/)supabase\//i.test(path) || SUPABASE_SQL.test(clean)) {
    for (const m of clean.matchAll(CREATE_TABLE)) {
      const table = tableKey(m[1] ?? '');
      if (!table.startsWith('public.') || enabled.has(table)) continue;
      const at = m.index ?? 0;
      findings.push(
        finding(
          'VS-OPEN-ACCESS',
          starts,
          at,
          at + m[0].length,
          'MEDIUM',
          `${table} 테이블을 만들고 RLS(Row Level Security)를 켜지 않았습니다. Supabase 에서는 RLS 가 꺼진 public 테이블을 브라우저에 공개된 anon 키로 누구나 읽고 쓸 수 있습니다.`,
        ),
      );
    }
  }

  for (const m of clean.matchAll(CREATE_POLICY)) {
    const table = tableKey(m[1] ?? '');
    const body = m[2] ?? '';
    const command = /\bfor\s+(all|select|insert|update|delete)\b/i.exec(body)?.[1]?.toLowerCase() ?? 'all';
    const roles = (/\bto\s+([\w\s,"]+?)(?=\s+(?:using|with)\b|\s*$)/i.exec(body)?.[1] ?? 'public')
      .toLowerCase()
      .split(/[\s,]+/)
      .map((r) => r.replace(/"/g, ''))
      .filter(Boolean);
    if (roles.every((r) => r === 'service_role')) continue; // service_role 은 원래 RLS 를 우회한다
    const anyone = roles.some((r) => r !== 'authenticated' && r !== 'service_role');
    const who = anyone ? '로그인하지 않은 사람까지 누구나' : '로그인한 사용자 누구나';
    const usingTrue = /\busing\s*\(\s*true\s*\)/i.test(body);
    const checkTrue = /\bwith\s+check\s*\(\s*true\s*\)/i.test(body);
    let problem: string | null = null;
    if (usingTrue && POLICY_ACTION[command]) {
      problem = `${who} ${table} 의 모든 행을 ${POLICY_ACTION[command]}할 수 있는 정책입니다 (using (true))`;
    } else if (checkTrue && anyone && (command === 'insert' || command === 'all')) {
      problem = `${who} ${table} 에 아무 값이나 넣을 수 있는 정책입니다 (with check (true))`;
    }
    if (!problem) continue;
    const at = m.index ?? 0;
    findings.push(
      finding(
        'VS-OPEN-ACCESS',
        starts,
        at,
        at + m[0].length,
        'HIGH',
        `${problem}. 행 소유자 조건(auth.uid() = user_id 등)으로 좁히세요.`,
      ),
    );
  }
  return findings;
}

// ── VS-OPEN-ACCESS: Firebase 보안 규칙 ─────────────────────────

const WRITE_METHODS = new Set(['write', 'create', 'update', 'delete']);

function accessVerb(methods: string[]): string {
  const writes = methods.some((m) => WRITE_METHODS.has(m));
  const reads = methods.some((m) => !WRITE_METHODS.has(m));
  return writes && reads ? '읽고 쓸' : writes ? '쓸' : '읽을';
}

/** firestore.rules·storage.rules */
function firebaseRulesFindings(content: string): Finding[] {
  const clean = content.replace(/\/\/[^\r\n]*|\/\*[\s\S]*?\*\//g, blank);
  if (!/\bservice\s+(?:cloud\.firestore|firebase\.storage)\b/.test(clean)) return [];
  const starts = lineStarts(content);
  const findings: Finding[] = [];
  const scopes: string[] = []; // 열린 블록마다 match 경로 (함수 블록은 '')
  // match 경로의 {bucket}·{document=**} 같은 변수 세그먼트는 블록이 아니라 경로의 일부다.
  const token = /\bmatch\s+((?:[^\s{}]|\{[^\s{}]*\})+)\s*\{|\ballow\s+([a-z,\s]+?)\s*(?::\s*if\s+([^;]*))?;|[{}]/g;
  for (const m of clean.matchAll(token)) {
    if (m[1] !== undefined) {
      scopes.push(m[1]);
      continue;
    }
    if (m[0] === '{') {
      scopes.push('');
      continue;
    }
    if (m[0] === '}') {
      scopes.pop();
      continue;
    }
    const methods = (m[2] ?? '').split(/[\s,]+/).filter(Boolean);
    const condition = (m[3] ?? 'true').replace(/\s+/g, ' ').trim(); // 조건 없는 allow 는 항상 허용
    const writes = methods.some((x) => WRITE_METHODS.has(x));
    const current = [...scopes].reverse().find(Boolean) ?? '';
    const everything = /^\/\{\w+=\*\*\}$/.test(current); // match /{document=**}
    const scope = everything ? '모든 문서' : `${current} 경로`;
    const verb = accessVerb(methods);
    let problem: string | null = null;
    if (/^\(?\s*true\s*\)?$/.test(condition) && (writes || everything)) {
      problem = `누구나 ${scope}를 ${verb} 수 있습니다 (if true)`;
    } else if (/request\.time\s*<\s*timestamp\.date\s*\(/.test(condition)) {
      problem = `테스트 모드 규칙입니다. 기한까지 누구나 ${scope}를 ${verb} 수 있고, 기한이 지나면 앱의 모든 요청이 거부됩니다`;
    } else if (everything && writes && /^request\.auth\s*!=\s*null$/.test(condition)) {
      problem = `로그인만 하면 누구나 다른 사용자의 데이터까지 ${scope}를 ${verb} 수 있습니다`;
    }
    if (!problem) continue;
    const at = m.index ?? 0;
    findings.push(
      finding(
        'VS-OPEN-ACCESS',
        starts,
        at,
        at + m[0].length,
        'HIGH',
        `Firebase 보안 규칙: ${problem}. request.auth.uid 로 본인 데이터만 허용하세요.`,
      ),
    );
  }
  return findings;
}

/** database.rules.json (Realtime Database) — 얕은 경로의 .read/.write 가 그 아래 전체에 적용된다 */
function rtdbRulesFindings(content: string): Finding[] {
  const clean = content.replace(/"(?:[^"\\]|\\.)*"|\/\/[^\r\n]*|\/\*[\s\S]*?\*\//g, (m) =>
    m.startsWith('"') ? m : blank(m),
  );
  if (!/"rules"\s*:/.test(clean)) return [];
  const matches = [...clean.matchAll(/"\.(read|write)"\s*:\s*(true|false|"(?:[^"\\]|\\.)*")/g)];
  if (matches.length === 0) return [];

  // 각 키 위치의 중괄호 깊이 (파일 { = 1, "rules": { = 2 → 루트 규칙)
  const depths: number[] = [];
  let depth = 0;
  let inString = false;
  let next = 0;
  for (let pos = 0; pos < clean.length && next < matches.length; pos++) {
    if (pos === matches[next]?.index) depths[next++] = depth;
    const c = clean[pos];
    if (inString) {
      if (c === '\\') pos++;
      else if (c === '"') inString = false;
    } else if (c === '"') inString = true;
    else if (c === '{') depth++;
    else if (c === '}') depth--;
  }

  const starts = lineStarts(content);
  const findings: Finding[] = [];
  matches.forEach((m, i) => {
    const kind = m[1] === 'write' ? '쓸' : '읽을';
    const value = (m[2] ?? '').replace(/^"|"$/g, '').replace(/\s+/g, ' ').trim();
    const root = depths[i] === 2;
    let problem: string | null = null;
    if (value === 'true' && (root || m[1] === 'write')) {
      problem = `누구나 ${root ? '데이터베이스 전체' : '이 경로 아래 전체'}를 ${kind} 수 있습니다`;
    } else if (root && /^auth\s*!==?\s*null$/.test(value)) {
      problem = `로그인만 하면 누구나 다른 사용자의 데이터까지 데이터베이스 전체를 ${kind} 수 있습니다`;
    }
    if (!problem) return;
    const at = m.index ?? 0;
    findings.push(
      finding(
        'VS-OPEN-ACCESS',
        starts,
        at,
        at + m[0].length,
        'HIGH',
        `Firebase Realtime Database 규칙: ${problem}. auth.uid 로 본인 경로만 허용하세요.`,
      ),
    );
  });
  return findings;
}

/** 코드가 아닌 설정 파일(.env·SQL 마이그레이션·Firebase 규칙)의 VS-CLIENT-SECRET·VS-OPEN-ACCESS */
export function configFileFindings(path: string, content: string, project?: ProjectContext): Finding[] {
  const fileName = path.slice(path.lastIndexOf('/') + 1).toLowerCase();
  if (fileName === '.env' || fileName.startsWith('.env.')) return envFileFindings(content);
  if (fileName.endsWith('.sql')) return sqlAccessFindings(path, content, project?.rlsTables);
  if (fileName.endsWith('.rules')) return firebaseRulesFindings(content);
  if (fileName.endsWith('rules.json')) return rtdbRulesFindings(content);
  return [];
}
