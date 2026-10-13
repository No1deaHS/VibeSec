/**
 * 외부 검증: npm run validate:external [-- --dir <내려받을 폴더>]
 * 공개 취약 프로젝트(Juice Shop, NodeGoat)를 고정 커밋으로 내려받아 정적 분석(AI 검증 전 단계)만 돌리고
 * - Recall: 프로젝트가 스스로 밝힌 알려진 취약점 중 탐지한 비율
 * - Precision: 판정 기록(TP/FP)이 있는 탐지 중 실제 취약 비율
 * 을 출력한다. 내려받은 코드는 실행하지 않고 읽기만 한다. 판정 기록이 없는 새 탐지는 "판정 대기"로 따로 보여 준다.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeSource, type Finding } from '../src/scanner/analyzer.js';
import { classifyFile, MAX_FILE_BYTES } from '../src/scanner/languages.js';
import {
  type ExternalProject,
  type KnownVuln,
  LINE_WINDOW,
  OUT_OF_SCOPE,
  PROJECTS,
  TRIAGE,
  VULN_GROUPS,
} from './external/labels.js';

interface Located extends Finding {
  project: string;
  path: string;
}

const dirFlag = process.argv.indexOf('--dir');
const baseDir =
  dirFlag > 0 && process.argv[dirFlag + 1]
    ? process.argv[dirFlag + 1]
    : fileURLToPath(new URL('../../.cache/external', import.meta.url));

/** 고정 커밋만 얕게 내려받는다 (이미 그 커밋이면 그대로 사용). */
function checkout(project: ExternalProject): string {
  const dir = join(baseDir, project.name);
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'core.longpaths=true', '-C', dir, ...args], { stdio: 'pipe' })
      .toString()
      .trim();
  if (!existsSync(join(dir, '.git'))) {
    mkdirSync(dir, { recursive: true });
    git('init', '-q');
    git('remote', 'add', 'origin', project.repo);
  }
  let head = '';
  try {
    head = git('rev-parse', 'HEAD');
  } catch {
    // 아직 체크아웃 전
  }
  if (head !== project.commit) {
    console.log(`${project.name}: ${project.commit.slice(0, 7)} 내려받는 중…`);
    git('fetch', '-q', '--depth', '1', 'origin', project.commit);
    git('checkout', '-q', '--force', 'FETCH_HEAD');
  }
  return dir;
}

function listFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === '.git' || name === 'node_modules') continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) listFiles(path, out);
    else out.push(path);
  }
  return out;
}

function scan(project: ExternalProject): { files: number; findings: Located[] } {
  const root = checkout(project);
  const findings: Located[] = [];
  let files = 0;
  for (const file of listFiles(root)) {
    const path = relative(root, file).split(sep).join('/');
    const { language } = classifyFile(path);
    // 서비스 업로드와 같은 기준: 512KB 를 넘는 파일(번들·외부 라이브러리)은 분석하지 않는다.
    if (!language || statSync(file).size > MAX_FILE_BYTES) continue;
    files++;
    for (const f of analyzeSource(path, readFileSync(file, 'utf8'), language).findings) {
      findings.push({ ...f, project: project.name, path });
    }
  }
  return { files, findings };
}

const hits = (k: KnownVuln, f: Located) =>
  f.project === k.project &&
  f.ruleCode === k.rule &&
  f.path === k.path &&
  Math.abs(f.startLine - k.line) <= LINE_WINDOW;

const ALL_KNOWN = VULN_GROUPS.flatMap((g) => g.vulns);

function verdictOf(f: Located): { verdict: 'TP' | 'FP' | null; reason: string } {
  if (ALL_KNOWN.some((k) => hits(k, f))) return { verdict: 'TP', reason: '알려진 취약점' };
  const triage = TRIAGE.find(
    (t) =>
      t.project === f.project &&
      t.rule === f.ruleCode &&
      (typeof t.path === 'string' ? t.path === f.path : t.path.test(f.path)),
  );
  return triage ? { verdict: triage.verdict, reason: triage.reason } : { verdict: null, reason: '' };
}

const pct = (num: number, den: number) => (den === 0 ? '  -  ' : `${((num / den) * 100).toFixed(1)}%`);

const all: Located[] = [];
console.log('프로젝트       커밋     분석 파일  탐지');
for (const project of PROJECTS) {
  const { files, findings } = scan(project);
  all.push(...findings);
  console.log(
    `${project.name.padEnd(13)}  ${project.commit.slice(0, 7)}  ${String(files).padStart(9)}  ${String(findings.length).padStart(4)}`,
  );
}

// ── Recall ──
const detected = ALL_KNOWN.filter((k) => all.some((f) => hits(k, f)));
const countIn = (list: KnownVuln[]) => list.filter((k) => detected.includes(k)).length;
console.log(
  `\n[Recall] 알려진 취약점 ${ALL_KNOWN.length}건 중 ${detected.length}건 탐지 (${pct(detected.length, ALL_KNOWN.length)})`,
);
for (const group of VULN_GROUPS) {
  const found = countIn(group.vulns);
  console.log(`  ${group.name}: ${found}/${group.vulns.length} (${pct(found, group.vulns.length)})`);
}
for (const project of PROJECTS) {
  const known = ALL_KNOWN.filter((k) => k.project === project.name);
  const found = known.filter((k) => detected.includes(k)).length;
  console.log(`  ${project.name}: ${found}/${known.length} (${pct(found, known.length)})`);
}
for (const k of ALL_KNOWN) {
  const mark = detected.includes(k) ? '✅' : '❌';
  console.log(`  ${mark} ${k.id.padEnd(18)} ${k.rule.padEnd(11)} ${k.path}:${k.line} — ${k.note}`);
}

// ── Precision ──
const rows = all.map((f) => ({ f, ...verdictOf(f) }));
const summarize = (label: string, list: typeof rows) => {
  const tp = list.filter((r) => r.verdict === 'TP').length;
  const fp = list.filter((r) => r.verdict === 'FP').length;
  const pending = list.length - tp - fp;
  console.log(
    `  ${label.padEnd(8)} ${String(tp).padStart(4)} ${String(fp).padStart(4)} ${String(pending).padStart(8)}   ${pct(tp, tp + fp)}`,
  );
};
console.log('\n[Precision] 정적 분석 단계 (AI 오탐 판정 전)');
console.log('  구분        TP   FP  판정 대기  Precision');
summarize(
  '시크릿 외',
  rows.filter((r) => r.f.ruleCode !== 'VS-SECRET'),
);
summarize(
  '시크릿',
  rows.filter((r) => r.f.ruleCode === 'VS-SECRET'),
);
summarize('전체', rows);

const reasons = new Map<string, number>();
for (const r of rows.filter((x) => x.verdict === 'FP')) {
  const key = `${r.f.ruleCode} ${r.reason}`;
  reasons.set(key, (reasons.get(key) ?? 0) + 1);
}
console.log('\n[오탐 원인]');
for (const [reason, count] of [...reasons].sort((a, b) => b[1] - a[1])) {
  console.log(`  ${String(count).padStart(4)}  ${reason}`);
}

const pending = rows.filter((r) => r.verdict === null);
if (pending.length) {
  console.log(`\n[판정 대기] 판정 기록이 없는 탐지 ${pending.length}건 — 확인 후 scripts/external/labels.ts 에 추가`);
  for (const { f } of pending.slice(0, 40)) {
    console.log(`  ${f.project}/${f.path}:${f.startLine} ${f.ruleCode} ${f.confidence} ${f.message.slice(0, 70)}`);
  }
}

if (OUT_OF_SCOPE.length) {
  console.log('\n[규칙 범위 밖] Recall 에 넣지 않은 알려진 취약점');
  for (const o of OUT_OF_SCOPE) console.log(`  ${o.id.padEnd(18)} ${o.project}/${o.path}:${o.line} — ${o.note}`);
}
