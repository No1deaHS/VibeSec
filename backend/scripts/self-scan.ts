/**
 * 자체 보안 점검: npm run self-scan
 * VibeSec 스캐너로 이 저장소의 backend/src·frontend/src 를 서비스 업로드와 같은 기준(파일 분류·512KB 제한)으로 분석한다.
 * 정적 분석 단계(AI 검증 전)만 돌리고, 탐지마다 판정 기록(self-scan-triage.ts)의 오탐 사유를 함께 보여 준다.
 * 실제 문제는 코드를 고쳐 탐지되지 않게 하므로 판정 기록에는 오탐만 남는다.
 * 판정 기록이 없는 새 탐지는 "판정 대기"로 표시하고 종료 코드 1 을 돌려준다.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeSource, type Finding } from '../src/scanner/analyzer.js';
import { classifyFile, MAX_FILE_BYTES } from '../src/scanner/languages.js';
import { SELF_TRIAGE } from './self-scan-triage.js';

const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url));
const TARGETS = ['backend/src', 'frontend/src'];

interface Located extends Finding {
  path: string;
  /** 탐지 시작 줄의 코드 (판정 기록과 맞추는 데 쓴다. 줄 번호는 코드가 바뀌면 밀리므로 쓰지 않는다) */
  code: string;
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

const findings: Located[] = [];
let files = 0;
for (const target of TARGETS) {
  for (const file of listFiles(join(REPO_ROOT, target))) {
    const path = relative(REPO_ROOT, file).split(sep).join('/');
    const { language } = classifyFile(path);
    if (!language || statSync(file).size > MAX_FILE_BYTES) continue;
    files++;
    const content = readFileSync(file, 'utf8');
    const lines = content.split(/\r?\n/);
    for (const f of analyzeSource(path, content, language).findings) {
      findings.push({ ...f, path, code: (lines[f.startLine - 1] ?? '').trim() });
    }
  }
}

const triageOf = (f: Located) =>
  SELF_TRIAGE.find((t) => t.rule === f.ruleCode && t.path === f.path && f.code.includes(t.code));

console.log(`자체 스캔: ${TARGETS.join(', ')} — 분석 파일 ${files}개, 탐지 ${findings.length}건\n`);
let pending = 0;
for (const f of findings) {
  const triage = triageOf(f);
  if (!triage) pending++;
  const verdict = triage ? '오탐' : '판정 대기';
  console.log(`[${verdict}] ${f.ruleCode} ${f.confidence} ${f.path}:${f.startLine}`);
  console.log(`  ${f.code.slice(0, 140)}`);
  console.log(`  ${triage ? `사유: ${triage.reason}` : `메시지: ${f.message}`}\n`);
}
const unused = SELF_TRIAGE.filter((t) => !findings.some((f) => triageOf(f) === t));
for (const t of unused) console.log(`(판정 기록 중 더 이상 탐지되지 않는 항목: ${t.rule} ${t.path} — ${t.code})`);
console.log(`\n요약: 탐지 ${findings.length}건 = 오탐 ${findings.length - pending}건 + 판정 대기 ${pending}건`);
process.exitCode = pending > 0 ? 1 : 0;
