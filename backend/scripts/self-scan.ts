/**
 * 자체 보안 점검: npm run self-scan
 * VibeSec 스캐너로 이 저장소의 backend/src·frontend/src 를 서비스 업로드와 같은 기준(파일 분류·512KB 제한)으로 분석한다.
 * 정적 분석 단계(AI 검증 전)만 돌리고, 탐지마다 판정 기록(self-scan-triage.ts)의 오탐 사유를 함께 보여 준다.
 * 판정 기록과는 규칙·파일·감싸는 함수(라우트)·탐지 구간의 고유한 코드 조각으로 맞춘다.
 * 실제 문제는 코드를 고쳐 탐지되지 않게 하므로 판정 기록에는 오탐만 남는다.
 * 판정 기록이 없는 새 탐지는 "판정 대기"로 표시하고 종료 코드 1 을 돌려준다.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from '@babel/parser';
import traverse, { type NodePath } from '@babel/traverse';
import type * as t from '@babel/types';
import { analyzeSource, type Finding, parserOptions } from '../src/scanner/analyzer.js';
import { classifyFile, isAstLanguage, type Language, MAX_FILE_BYTES } from '../src/scanner/languages.js';
import { SELF_TRIAGE, type SelfTriage } from './self-scan-triage.js';

const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url));
const TARGETS = ['backend/src', 'frontend/src'];
const TOP_LEVEL = '(파일 최상위)';
/** 라우트 등록으로 보는 호출: app.get('/경로', ..., 핸들러) */
const ROUTE_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'all', 'route']);

interface Located extends Finding {
  path: string;
  /** 감싸는 함수 또는 라우트 */
  scope: string;
  /** 탐지 시작 줄의 코드 (출력용) */
  code: string;
  /** 탐지 구간(시작~끝 줄)의 코드 (판정 기록의 고유 조각을 찾는 데 쓴다. 줄 번호는 코드가 바뀌면 밀리므로 쓰지 않는다) */
  span: string;
}

function listFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === 'generated') continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) listFiles(path, out);
    else out.push(path);
  }
  return out;
}

/** 함수에 붙일 이름: 선언·변수·속성·메서드 이름, 라우트 등록 콜백이면 "GET /경로". 붙일 이름이 없으면 null */
function functionLabel(fn: NodePath<t.Function>): string | null {
  const { node, parent } = fn;
  if ((node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression') && node.id) return node.id.name;
  if ((node.type === 'ObjectMethod' || node.type === 'ClassMethod') && node.key.type === 'Identifier') {
    return node.key.name;
  }
  if (parent.type === 'VariableDeclarator' && parent.id.type === 'Identifier') return parent.id.name;
  if ((parent.type === 'ObjectProperty' || parent.type === 'ClassProperty') && parent.key.type === 'Identifier') {
    return parent.key.name;
  }
  if (
    parent.type === 'CallExpression' &&
    parent.callee.type === 'MemberExpression' &&
    parent.callee.property.type === 'Identifier' &&
    ROUTE_METHODS.has(parent.callee.property.name)
  ) {
    const route = parent.arguments[0];
    if (route?.type === 'StringLiteral') return `${parent.callee.property.name.toUpperCase()} ${route.value}`;
  }
  return null;
}

/** 줄 번호 → 그 줄을 감싸는 이름 있는 함수 중 가장 안쪽 것 (이름 없는 콜백은 건너뛰고 바깥 함수를 쓴다) */
function scopeFinder(path: string, content: string, language: Language): (line: number) => string {
  if (!isAstLanguage(language)) return () => TOP_LEVEL;
  const named: { start: number; end: number; label: string }[] = [];
  try {
    traverse(parse(content, parserOptions(path, language, true)), {
      Function(fn) {
        const label = functionLabel(fn);
        const loc = fn.node.loc;
        if (label && loc) named.push({ start: loc.start.line, end: loc.end.line, label });
      },
    });
  } catch {
    return () => TOP_LEVEL; // 구문 분석이 안 되면 함수를 알 수 없으므로 파일 최상위로 본다
  }
  return (line) => {
    const around = named.filter((r) => r.start <= line && line <= r.end);
    around.sort((a, b) => a.end - a.start - (b.end - b.start)); // 안쪽 함수일수록 범위가 좁다
    return around[0]?.label ?? TOP_LEVEL;
  };
}

const findings: Located[] = [];
let files = 0;
for (const target of TARGETS) {
  for (const file of listFiles(join(REPO_ROOT, target))) {
    const path = relative(REPO_ROOT, file).split(sep).join('/');
    const { language } = classifyFile(path);
    if (!language || statSync(file).size > MAX_FILE_BYTES) continue;
    files++;
    const content = readFileSync(file, 'utf8');
    const found = analyzeSource(path, content, language).findings;
    if (!found.length) continue;
    const lines = content.split(/\r?\n/);
    const scopeAt = scopeFinder(path, content, language);
    for (const f of found) {
      findings.push({
        ...f,
        path,
        scope: scopeAt(f.startLine),
        code: (lines[f.startLine - 1] ?? '').trim(),
        span: lines.slice(f.startLine - 1, f.endLine).join('\n'),
      });
    }
  }
}

const matches = (t: SelfTriage, f: Located) =>
  t.rule === f.ruleCode && t.path === f.path && t.scope === f.scope && f.span.includes(t.code);
/** 기록 하나가 탐지 여러 건에 맞으면 같은 모양의 새 코드일 수 있으므로 어느 것도 오탐으로 처리하지 않는다 */
const matchCount = new Map(SELF_TRIAGE.map((t) => [t, findings.filter((f) => matches(t, f)).length]));
const triageOf = (f: Located) => SELF_TRIAGE.find((t) => matchCount.get(t) === 1 && matches(t, f));
const ambiguousOf = (f: Located) => SELF_TRIAGE.find((t) => (matchCount.get(t) ?? 0) > 1 && matches(t, f));

console.log(`자체 스캔: ${TARGETS.join(', ')} — 분석 파일 ${files}개, 탐지 ${findings.length}건\n`);
let pending = 0;
for (const f of findings) {
  const triage = triageOf(f);
  if (!triage) pending++;
  const verdict = triage ? '오탐' : '판정 대기';
  console.log(`[${verdict}] ${f.ruleCode} ${f.confidence} ${f.path}:${f.startLine} — 위치: ${f.scope}`);
  console.log(`  ${f.code.slice(0, 140)}`);
  const ambiguous = triage ? undefined : ambiguousOf(f);
  if (ambiguous) {
    console.log(
      `  판정 기록 "${ambiguous.code}" 가 이 위치의 탐지 ${matchCount.get(ambiguous)}건에 맞아 오탐으로 처리하지 않음 — 쿼리마다 고유한 조각으로 나눠 기록`,
    );
  }
  console.log(`  ${triage ? `사유: ${triage.reason}` : `메시지: ${f.message}`}\n`);
}
const unused = SELF_TRIAGE.filter((t) => matchCount.get(t) === 0);
for (const t of unused) {
  console.log(`(판정 기록 중 더 이상 탐지되지 않는 항목: ${t.rule} ${t.path} ${t.scope} — ${t.code})`);
}
console.log(`\n요약: 탐지 ${findings.length}건 = 오탐 ${findings.length - pending}건 + 판정 대기 ${pending}건`);
process.exitCode = pending > 0 ? 1 : 0;
