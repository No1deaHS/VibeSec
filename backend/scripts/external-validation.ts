/**
 * 외부 검증: npm run validate:external [-- --dir <내려받을 폴더>] [-- --ai [--max-ai-calls <n>] [--dry-run] [--ai-fresh]]
 * 공개 취약 프로젝트(Juice Shop, NodeGoat, DVNA)를 고정 커밋으로 내려받아 정적 분석(AI 검증 전 단계)을 돌리고
 * - Recall: 프로젝트가 스스로 밝힌 알려진 취약점 중 탐지한 비율
 * - Precision: 판정 기록(TP/FP)이 있는 탐지 중 실제 취약 비율
 * 을 출력한다. 내려받은 코드는 실행하지 않고 읽기만 한다. 판정 기록이 없는 새 탐지는 "판정 대기"로 따로 보여 준다.
 *
 * --ai: 정적 탐지를 서비스와 같은 방식으로 실제 AI 검증기에 보내, REJECTED 로 판정된 탐지를 뺀 Precision·Recall 을
 *       정적 단계 수치와 나란히 출력한다 (ANTHROPIC_API_KEY 필요, 없으면 예상 호출 수·비용만 안내하고 끝낸다).
 *   --max-ai-calls <n>  검증 묶음 호출 상한 (심각도·신뢰도 높은 묶음부터, 묶음당 재요청 포함 최대 2회 요청)
 *   --dry-run           AI 를 부르지 않고 예상 호출 수·토큰·비용만 출력
 *   --ai-fresh          저장된 이전 판정(.cache/external/ai-verdicts.json)을 쓰지 않고 다시 부른다
 */
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadDotEnv } from '../src/config.js';
import { AiVerifier, type VerifyResult } from '../src/pipeline/ai-verifier.js';
import { ClaudeModelClient } from '../src/pipeline/claude-client.js';
import { analyzeSource, type Finding } from '../src/scanner/analyzer.js';
import { classifyFile, type Language, MAX_FILE_BYTES } from '../src/scanner/languages.js';
import {
  aiVerdictOf,
  estimateInputTokens,
  loadVerdictCache,
  MeteredClient,
  planAiTargets,
  runAiTargets,
  type StageVerdict,
  saveVerdictCache,
} from './external/ai-stage.js';
import {
  type ExternalProject,
  type KnownVuln,
  LINE_WINDOW,
  OUT_OF_SCOPE,
  PROJECTS,
  TRIAGE,
  type Triage,
  VULN_GROUPS,
} from './external/labels.js';

interface Located extends Finding {
  project: string;
  path: string;
  language: Language;
}

const flagValue = (name: string) => {
  const index = process.argv.indexOf(name);
  return index > 0 ? process.argv[index + 1] : undefined;
};
const baseDir = flagValue('--dir') ?? fileURLToPath(new URL('../../.cache/external', import.meta.url));
const aiMode = process.argv.includes('--ai');
const dryRun = process.argv.includes('--dry-run');
const aiFresh = process.argv.includes('--ai-fresh');
const DEFAULT_MAX_AI_CALLS = 150;
const maxAiCalls = Number(flagValue('--max-ai-calls') ?? DEFAULT_MAX_AI_CALLS);
if (!Number.isInteger(maxAiCalls) || maxAiCalls < 0) {
  console.error('--max-ai-calls 는 0 이상의 정수여야 합니다');
  process.exit(1);
}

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

/** 탐지가 나온 파일의 내용 (AI 단계에서 취약 구간·주변 문맥을 만들 때 쓴다) */
const contents = new Map<string, string>();
const contentKey = (f: { project: string; path: string }) => `${f.project}/${f.path}`;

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
    const content = readFileSync(file, 'utf8');
    const found = analyzeSource(path, content, language).findings;
    if (found.length) contents.set(contentKey({ project: project.name, path }), content);
    for (const f of found) findings.push({ ...f, project: project.name, path, language });
  }
  return { files, findings };
}

const triageMatches = (t: Triage, f: Located) =>
  t.project === f.project &&
  t.rule === f.ruleCode &&
  (typeof t.path === 'string' ? t.path === f.path : t.path.test(f.path)) &&
  (t.line === undefined || t.line === f.startLine);

/** 줄까지 지정한 판정 기록: 정답 줄 근처라 창에 걸리지만 그 취약점이 아닌 탐지 (정답 목록보다 먼저 본다) */
const lineTriageOf = (f: Located) => TRIAGE.find((t) => t.line !== undefined && triageMatches(t, f));

const hits = (k: KnownVuln, f: Located) =>
  f.project === k.project &&
  f.ruleCode === k.rule &&
  f.path === k.path &&
  Math.abs(f.startLine - k.line) <= LINE_WINDOW &&
  !lineTriageOf(f);

const ALL_KNOWN = VULN_GROUPS.flatMap((g) => g.vulns);

function verdictOf(f: Located): { verdict: 'TP' | 'FP' | null; reason: string } {
  const exact = lineTriageOf(f);
  if (exact) return { verdict: exact.verdict, reason: exact.reason };
  if (ALL_KNOWN.some((k) => hits(k, f))) return { verdict: 'TP', reason: '알려진 취약점' };
  const triage = TRIAGE.find((t) => t.line === undefined && triageMatches(t, f));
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

// ── AI 단계 (--ai) ──

/** 100만 토큰당 USD (2026-11 기준 Claude API 가격). 표에 없는 모델은 토큰 수만 보여 준다. */
const AI_PRICES: Record<string, { input: number; output: number }> = {
  'claude-opus-5-5': { input: 4, output: 20 },
  'claude-sonnet-5-5': { input: 2, output: 10 },
  'claude-haiku-5-5': { input: 0.1, output: 0.5 },
};
/**
 * 호출량 어림값. 2026-11-25 claude-opus-5-5 실측(검증 묶음 111회 · 요청 139회, 입력 214,845 · 출력 95,005 토큰, 약 $2.76)으로 보정했다.
 * - 재요청: 묶음의 약 25% (대부분 추천 코드 재검사 실패 후 다시 요청)
 * - 출력: 요청당 평균 약 680 토큰 (판정·설명·추천 코드 + effort medium 의 thinking), 범위는 550~1,000 으로 둔다
 * - 입력: 요청당 평균 약 1,550 토큰 (estimateInputTokens 에서 보정)
 * 다른 모델은 thinking 양이 달라 출력 토큰이 다를 수 있다. 최악은 모든 묶음 재요청 + 요청당 출력 상한(max_tokens 8,000).
 */
const ESTIMATE = { retryRate: 0.25, output: { low: 550, high: 1_000 }, maxOutput: 8_000 };

const VERDICT_LABEL: Record<StageVerdict, string> = {
  REJECTED: '✅ 걸러짐',
  CONFIRMED: '❌ 남음 (AI 도 취약으로 판정)',
  UNVERIFIED: '❌ 남음 (AI 판정 실패 — 워커처럼 탐지 유지)',
  NOT_CALLED: '⏸ 남음 (상한 밖이라 호출 안 함)',
  NOT_SENT: '⏸ 남음 (AI 에 보내지 않는 규칙)',
};

const num = (n: number) => Math.round(n).toLocaleString('en-US');
const oneLine = (text: string | null | undefined, max = 120) => (text ?? '').replace(/\s+/g, ' ').trim().slice(0, max);

function printEstimate(inputs: number[], model: string): void {
  const calls = inputs.length;
  const firstInput = inputs.reduce((sum, n) => sum + n, 0);
  const requests = Math.round(calls * (1 + ESTIMATE.retryRate));
  const input = firstInput * (1 + ESTIMATE.retryRate);
  const [outLow, outHigh] = [requests * ESTIMATE.output.low, requests * ESTIMATE.output.high];
  console.log(
    `  예상 요청 약 ${requests}회 (묶음 ${calls}개 + 재요청 약 ${ESTIMATE.retryRate * 100}%, 최대 ${calls * 2}회)`,
  );
  console.log(`  예상 토큰: 입력 약 ${num(input)} · 출력 약 ${num(outLow)}~${num(outHigh)}`);
  const price = AI_PRICES[model];
  if (!price) return;
  const cost = (inTokens: number, outTokens: number) =>
    `$${((inTokens * price.input + outTokens * price.output) / 1e6).toFixed(2)}`;
  console.log(
    `  예상 비용: 약 ${cost(input, outLow)}~${cost(input, outHigh)}` +
      ` · 최악 ${cost(firstInput * 2, calls * 2 * ESTIMATE.maxOutput)} (모든 묶음 재요청 + 출력 상한)`,
  );
  console.log(
    `  (${model} 100만 토큰당 입력 $${price.input} · 출력 $${price.output}. claude-opus-5-5 실측으로 보정한 어림값)`,
  );
}

const KEY_GUIDANCE = [
  '',
  '  ANTHROPIC_API_KEY 가 없어 AI 단계를 실행하지 않고 끝냅니다. 실행 방법 (backend 폴더에서):',
  "    Git Bash: read -rsp 'API 키: ' ANTHROPIC_API_KEY && export ANTHROPIC_API_KEY && npm run validate:external -- --ai",
  '    또는 저장소 루트 .env 의 ANTHROPIC_API_KEY= 에 넣어 두면 읽는다 (.env 는 git 에 올라가지 않음).',
  '  호출을 줄이려면 --max-ai-calls <n> (심각도·신뢰도 높은 묶음부터), 부르지 않고 계획만 보려면 --dry-run',
].join('\n');

async function aiStage(): Promise<void> {
  loadDotEnv(); // 루트 .env 의 ANTHROPIC_API_KEY·AI_MODEL·AI_TIMEOUT_MS (이미 설정한 환경 변수는 덮어쓰지 않음)
  const apiKey = process.env.ANTHROPIC_API_KEY || undefined;
  const model = process.env.AI_MODEL || 'claude-opus-5-5';
  const timeoutMs = Number(process.env.AI_TIMEOUT_MS) || 30_000;
  const cacheFile = join(baseDir, 'ai-verdicts.json');

  const targets = planAiTargets(all, (f) => contents.get(contentKey(f)) ?? '');
  const cached: Map<string, VerifyResult> = aiFresh ? new Map() : loadVerdictCache(cacheFile, model);
  const uncached = targets.filter((t) => !cached.has(t.key));
  const toCall = uncached.slice(0, maxAiCalls);
  const sent = targets.reduce((sum, t) => sum + t.members.length, 0);
  console.log(
    `\n[AI 단계] 모델 ${model} (${process.env.AI_MODEL ? 'AI_MODEL 설정' : '기본값'}) · 보낼 탐지 ${sent}건 → 검증 묶음 ${targets.length}개 (입력이 같은 탐지는 한 번만 부른다)`,
  );
  console.log(
    `  이전 판정 재사용 ${targets.length - uncached.length}개 · 이번에 부를 묶음 ${toCall.length}개 (상한 ${maxAiCalls})` +
      (uncached.length > toCall.length ? ` · 상한 밖 ${uncached.length - toCall.length}개는 판정 없이 남김` : ''),
  );
  if (toCall.length) printEstimate(toCall.map(estimateInputTokens), model);

  if (dryRun || (toCall.length && !apiKey)) {
    const fps = rows.filter((r) => r.verdict === 'FP');
    console.log(`\n  정적 오탐 ${fps.length}건의 호출 순서 (상한이 순서보다 작으면 판정 없이 남는다)`);
    for (const { f } of fps) {
      const { order } = aiVerdictOf(f, targets, cached);
      console.log(
        `    ${order ? `#${order}`.padEnd(4) : '보내지 않음'}  ${f.project}/${f.path}:${f.startLine} ${f.ruleCode}`,
      );
    }
    if (dryRun) {
      console.log('\n--dry-run: AI 를 부르지 않고 끝냅니다.');
      return;
    }
    console.log(KEY_GUIDANCE);
    process.exitCode = 1;
    return;
  }

  let results = cached;
  if (toCall.length && apiKey) {
    const metered = new MeteredClient((onUsage) => new ClaudeModelClient(apiKey, model, timeoutMs, onUsage));
    const started = Date.now();
    const fresh = await runAiTargets(toCall, new AiVerifier(metered), metered, {
      onProgress: (done, total) => {
        if (done % 10 === 0 || done === total) {
          console.log(`  진행 ${done}/${total} (요청 ${metered.requests}회 · 실패 ${metered.failures}회)`);
        }
      },
    });
    results = new Map([...cached, ...fresh]);
    saveVerdictCache(cacheFile, model, results);
    const price = AI_PRICES[model];
    const spent = price
      ? ` · 비용 약 $${((metered.inputTokens * price.input + metered.outputTokens * price.output) / 1e6).toFixed(2)}`
      : '';
    console.log(
      `  실제 사용: 요청 ${metered.requests}회 (실패 ${metered.failures}회) · 입력 ${num(metered.inputTokens)} · 출력 ${num(metered.outputTokens)} 토큰${spent} · ${num((Date.now() - started) / 1000)}초`,
    );
    console.log(`  판정 저장: ${cacheFile} (다시 실행하면 같은 입력은 부르지 않는다, --ai-fresh 로 무시)`);
    if (metered.stopReason) {
      console.log(`  ⚠ 중간에 멈춤: ${metered.stopReason}. 부르지 못한 묶음은 판정 없이 남긴다.`);
      process.exitCode = 1;
    }
  }

  const judged = rows.map((r) => ({ ...r, ai: aiVerdictOf(r.f, targets, results) }));
  const tally = (verdict: StageVerdict) => judged.filter((r) => r.ai.verdict === verdict).length;
  console.log(
    `\n[AI 판정] 탐지 ${judged.length}건: CONFIRMED ${tally('CONFIRMED')} · REJECTED ${tally('REJECTED')} · UNVERIFIED ${tally('UNVERIFIED')} · 호출 안 함 ${tally('NOT_CALLED')} · 보내지 않는 규칙 ${tally('NOT_SENT')}`,
  );

  // REJECTED 만 뺀다. 판정 실패(UNVERIFIED)·호출 안 함은 서비스에서도 탐지로 남으므로 그대로 센다.
  const kept = judged.filter((r) => r.ai.verdict !== 'REJECTED');
  const cells = (list: typeof rows) => {
    const tp = list.filter((r) => r.verdict === 'TP').length;
    const fp = list.filter((r) => r.verdict === 'FP').length;
    const pending = list.length - tp - fp;
    return `${String(tp).padStart(4)} ${String(fp).padStart(4)} ${String(pending).padStart(5)}  ${pct(tp, tp + fp).padStart(9)}`;
  };
  const isSecret = (r: { f: Located }) => r.f.ruleCode === 'VS-SECRET';
  console.log('\n[Precision·Recall] 정적 단계 → AI 판정 후 (AI 가 REJECTED 로 판정한 탐지만 뺀다)');
  console.log('  구분         정적  TP   FP  대기  Precision  │  AI 후  TP   FP  대기  Precision');
  const line = (label: string, before: typeof rows, after: typeof rows) =>
    console.log(`  ${label.padEnd(9)}   ${cells(before)}  │      ${cells(after)}`);
  line(
    '시크릿 외',
    rows.filter((r) => !isSecret(r)),
    kept.filter((r) => !isSecret(r)),
  );
  line('시크릿', rows.filter(isSecret), kept.filter(isSecret));
  line('전체', rows, kept);
  const aiDetected = ALL_KNOWN.filter((k) => kept.some((r) => hits(k, r.f)));
  const recall = (found: number) => `${found}/${ALL_KNOWN.length} (${pct(found, ALL_KNOWN.length)})`;
  console.log(`  Recall      ${recall(detected.length).padStart(24)}  │  ${recall(aiDetected.length).padStart(24)}`);
  // Recall 은 알려진 취약점 기준이라, TP 로 판정한 탐지 중 AI 가 남긴 비율도 함께 본다.
  const staticTp = rows.filter((r) => r.verdict === 'TP').length;
  const keptTp = kept.filter((r) => r.verdict === 'TP').length;
  console.log(`  TP 탐지 유지 ${staticTp}건 → ${keptTp}건 (${pct(keptTp, staticTp)}) — 줄어든 TP 는 아래 목록`);

  const fps = judged.filter((r) => r.verdict === 'FP');
  const filtered = fps.filter((r) => r.ai.verdict === 'REJECTED').length;
  console.log(`\n[정적 오탐 ${fps.length}건의 AI 판정] ${filtered}건 걸러짐 · ${fps.length - filtered}건 남음`);
  for (const r of fps) {
    const order = r.ai.order ? ` (호출 순서 #${r.ai.order})` : '';
    console.log(
      `  ${VERDICT_LABEL[r.ai.verdict]}  ${r.f.project}/${r.f.path}:${r.f.startLine} ${r.f.ruleCode}${order}`,
    );
    console.log(`      오탐 사유: ${oneLine(r.reason)}`);
    if (r.ai.result?.explanation) console.log(`      AI 설명: ${oneLine(r.ai.result.explanation)}`);
  }

  const rejectedTps = judged.filter((r) => r.verdict === 'TP' && r.ai.verdict === 'REJECTED');
  console.log(`\n[AI 가 걸러 낸 실제 취약점] TP 인데 REJECTED 로 판정된 탐지 ${rejectedTps.length}건`);
  for (const r of rejectedTps) {
    console.log(
      `  ${r.f.project}/${r.f.path}:${r.f.startLine} ${r.f.ruleCode} — AI 설명: ${oneLine(r.ai.result?.explanation)}`,
    );
  }
  const lost = detected.filter((k) => !aiDetected.includes(k));
  if (lost.length) console.log(`  → Recall 에서 빠진 알려진 취약점: ${lost.map((k) => k.id).join(', ')}`);

  const unlabeled = judged.filter((r) => r.verdict === null);
  if (unlabeled.length) {
    console.log(`\n[판정 대기 탐지의 AI 판정] ${unlabeled.length}건 — labels.ts 에 판정을 남길 때 참고`);
    for (const r of unlabeled.slice(0, 40)) {
      console.log(`  ${r.ai.verdict.padEnd(10)} ${r.f.project}/${r.f.path}:${r.f.startLine} ${r.f.ruleCode}`);
    }
  }
}

if (aiMode) await aiStage();
