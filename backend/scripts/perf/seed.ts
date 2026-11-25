/**
 * 성능 측정용 테스트 데이터: 사용자 1명 · 프로젝트 5개 · 스캔 200개 · 취약점 20,000건.
 * 고정 시드 난수로 만들어 몇 번을 돌려도 같은 데이터(같은 ID·개수·분포)가 나온다.
 * 테스트 DB 에만 쓴다 (index.ts 가 DB 이름이 _test 로 끝나는지 확인한 뒤 부른다).
 */
import { createHash } from 'node:crypto';
import type { Db } from '../../src/db/pool.js';
import { refreshScanSummary } from '../../src/pipeline/scoring.js';
import type { Language } from '../../src/scanner/languages.js';
import { RULES, SEVERITIES } from '../../src/scanner/rules.js';

export const SEED_SIZE = { projects: 5, scans: 200, vulnerabilities: 20_000 } as const;

/** 실패한 스캔: 50번째마다 (취약점 없음) */
const isFailedScan = (index: number) => index % 50 === 49;
/** 스캔 시각: 2026-08-01 부터 12시간 간격 (200개 = 100일) */
const BASE_TIME = Date.UTC(2026, 7, 1);
const SCAN_INTERVAL_MS = 12 * 60 * 60 * 1000;
/** 원문 보관 기간(7일) 안의 최근 스캔만 파일 원문이 남아 있다 */
const SCANS_WITH_CONTENT = 14;
const INSERT_BATCH = 2_000;

/** mulberry32: 고정 시드 난수 (같은 시드면 같은 수열) */
export function createRandom(seed: number) {
  let state = seed >>> 0;
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    int: (min: number, max: number) => min + Math.floor(next() * (max - min + 1)),
    pick: <T>(items: readonly T[]): T => items[Math.floor(next() * items.length)] as T,
    chance: (p: number) => next() < p,
    /** 표준 정규분포 (Box-Muller) */
    normal: () => Math.sqrt(-2 * Math.log(1 - next())) * Math.cos(2 * Math.PI * next()),
  };
}

type Random = ReturnType<typeof createRandom>;

const FILE_KINDS: ReadonlyArray<{ dir: string; ext: string; language: Language }> = [
  { dir: 'src/routes', ext: 'js', language: 'javascript' },
  { dir: 'src/lib', ext: 'js', language: 'javascript' },
  { dir: 'src/services', ext: 'ts', language: 'typescript' },
  { dir: 'app/api/users', ext: 'ts', language: 'typescript' },
  { dir: 'app/dashboard', ext: 'tsx', language: 'typescript' },
  { dir: 'components', ext: 'jsx', language: 'javascript' },
  { dir: 'views', ext: 'html', language: 'html' },
  { dir: 'supabase/migrations', ext: 'sql', language: 'text' },
  { dir: 'config', ext: 'json', language: 'text' },
];

const repeatTo = (text: string, length: number) => text.repeat(Math.ceil(length / text.length)).slice(0, length);
const SNIPPET_LINE = 'const rows = await db.query("SELECT * FROM users WHERE id = " + req.query.id);\n';
const EXPLANATION =
  '사용자 입력이 검증 없이 쿼리 문자열에 이어 붙여져 공격자가 조건을 바꿀 수 있습니다. 매개변수 바인딩으로 값을 분리해야 합니다. ';
const SUGGESTED = 'const rows = await db.query("SELECT * FROM users WHERE id = $1", [req.query.id]);\n';
const FILE_CONTENT = 'export function handler(req, res) {\n  return res.json({ ok: true });\n}\n';

export interface SeedResult {
  userId: number;
  projectIds: number[];
  scans: { total: number; completed: number; failed: number };
  files: number;
  vulnerabilities: number;
  /** 취약점이 가장 많은 스캔 (목록 API 의 최악 조건) */
  largestScan: { id: number; vulnerabilities: number };
}

/** 스캔별 취약점 수: 로그정규 가중치로 나눈 뒤 합이 정확히 total 이 되게 맞춘다 (깨끗한 스캔부터 큰 스캔까지 섞임) */
function splitCounts(random: Random, slots: number, total: number): number[] {
  const weights = Array.from({ length: slots }, () => Math.exp(0.9 * random.normal()));
  const sum = weights.reduce((a, b) => a + b, 0);
  const counts = weights.map((w) => Math.floor((total * w) / sum));
  let rest = total - counts.reduce((a, b) => a + b, 0);
  for (let i = 0; rest > 0; i = (i + 1) % slots, rest--) counts[i] = (counts[i] ?? 0) + 1;
  return counts;
}

export async function seedPerfData(db: Db, userId: number): Promise<SeedResult> {
  const random = createRandom(20261125);

  // ── 프로젝트 5개 ──
  const projectIds: number[] = [];
  for (let p = 0; p < SEED_SIZE.projects; p++) {
    const { rows } = await db.query<{ id: number }>(
      'INSERT INTO projects (user_id, name, created_at) VALUES ($1, $2, $3) RETURNING id',
      [userId, `perf-project-${p + 1}`, new Date(BASE_TIME + p * 60_000)],
    );
    projectIds.push(rows[0]?.id as number);
  }

  // ── 스캔 200개 (프로젝트마다 40개, 번갈아 가며) ──
  const scanIds: number[] = [];
  for (let i = 0; i < SEED_SIZE.scans; i++) {
    const queued = BASE_TIME + i * SCAN_INTERVAL_MS;
    const started = queued + random.int(200, 3_000);
    const finished = started + random.int(2_000, 30_000);
    const failed = isFailedScan(i);
    const { rows } = await db.query<{ id: number }>(
      `INSERT INTO scans (user_id, project_id, name, status, file_count, error_message, queued_at, started_at, finished_at)
       VALUES ($1, $2, $3, $4, 0, $5, $6, $7, $8) RETURNING id`,
      [
        userId,
        projectIds[i % SEED_SIZE.projects],
        `perf-scan-${i + 1}`,
        failed ? 'FAILED' : 'COMPLETED',
        failed ? '분석 중 오류가 발생했습니다 (Error)' : null,
        new Date(queued),
        new Date(started),
        new Date(finished),
      ],
    );
    scanIds.push(rows[0]?.id as number);
  }

  // ── 파일: 스캔마다 10~60개 ──
  const files = {
    scanId: [] as number[],
    path: [] as string[],
    language: [] as string[],
    content: [] as (string | null)[],
  };
  const fileKeys: string[][] = [];
  scanIds.forEach((scanId, i) => {
    const count = random.int(10, 60);
    const hasContent = i >= SEED_SIZE.scans - SCANS_WITH_CONTENT;
    const keys: string[] = [];
    for (let k = 0; k < count; k++) {
      const kind = random.pick(FILE_KINDS);
      const path = `${kind.dir}/file-${k + 1}.${kind.ext}`;
      files.scanId.push(scanId);
      files.path.push(path);
      files.language.push(kind.language);
      files.content.push(hasContent ? repeatTo(FILE_CONTENT, 1_500) : null);
      keys.push(path);
    }
    fileKeys.push(keys);
  });
  const insertedFiles = await db.query<{ id: number; scan_id: number; path: string }>(
    `INSERT INTO scan_files (scan_id, path, language, content, status)
     SELECT s, p, l, c, 'ANALYZED' FROM unnest($1::bigint[], $2::text[], $3::text[], $4::text[]) AS t(s, p, l, c)
     RETURNING id, scan_id, path`,
    [files.scanId, files.path, files.language, files.content],
  );
  const fileIdByKey = new Map(insertedFiles.rows.map((r) => [`${r.scan_id}|${r.path}`, r.id]));
  await db.query(
    'UPDATE scans s SET file_count = (SELECT COUNT(*) FROM scan_files f WHERE f.scan_id = s.id) WHERE s.user_id = $1',
    [userId],
  );

  // ── 취약점 20,000건 (완료된 스캔에만) ──
  const completed = scanIds.map((id, i) => ({ id, i })).filter(({ i }) => !isFailedScan(i));
  const counts = splitCounts(random, completed.length, SEED_SIZE.vulnerabilities);
  const columns = {
    scanId: [] as number[],
    fileId: [] as number[],
    rule: [] as string[],
    severity: [] as string[],
    startLine: [] as number[],
    endLine: [] as number[],
    startCol: [] as number[],
    endCol: [] as number[],
    snippet: [] as string[],
    message: [] as string[],
    verdict: [] as string[],
    explanation: [] as (string | null)[],
    model: [] as (string | null)[],
    suggested: [] as (string | null)[],
    suggestionStatus: [] as string[],
    suggestionVersion: [] as (number | null)[],
    adoptedVersion: [] as (number | null)[],
    status: [] as string[],
    adoption: [] as (string | null)[],
    feedbackAt: [] as (Date | null)[],
    createdAt: [] as Date[],
    hash: [] as (string | null)[],
  };
  let serial = 0;
  completed.forEach(({ id: scanId, i }, slot) => {
    const keys = fileKeys[i] ?? [];
    const createdAt = new Date(BASE_TIME + i * SCAN_INTERVAL_MS + 10_000);
    for (let n = 0; n < (counts[slot] ?? 0); n++) {
      const rule = random.pick(RULES);
      const roll = random.next();
      const verdict = roll < 0.65 ? 'CONFIRMED' : roll < 0.8 ? 'REJECTED' : 'UNVERIFIED';
      const verified = verdict !== 'UNVERIFIED';
      const suggestionStatus =
        verdict === 'CONFIRMED' ? (random.chance(0.8) ? 'VALID' : random.chance(0.5) ? 'INVALID' : 'NONE') : 'NONE';
      const adoption =
        suggestionStatus === 'VALID' && random.chance(0.3) ? (random.chance(0.7) ? 'ACCEPTED' : 'REJECTED') : null;
      const falsePositive = verdict !== 'REJECTED' && random.chance(0.03);
      const startLine = random.int(1, 400);
      columns.scanId.push(scanId);
      columns.fileId.push(fileIdByKey.get(`${scanId}|${random.pick(keys)}`) as number);
      columns.rule.push(rule.code);
      columns.severity.push(verified && random.chance(0.2) ? random.pick(SEVERITIES) : rule.severity);
      columns.startLine.push(startLine);
      columns.endLine.push(startLine + random.int(0, 5));
      columns.startCol.push(random.int(0, 40));
      columns.endCol.push(random.int(41, 120));
      columns.snippet.push(repeatTo(SNIPPET_LINE, random.int(120, 320)));
      columns.message.push(`${rule.name} 가능성: 신뢰할 수 없는 입력이 위험한 API 로 전달됩니다`);
      columns.verdict.push(verdict);
      columns.explanation.push(verified ? repeatTo(EXPLANATION, random.int(250, 600)) : null);
      columns.model.push(verified ? 'claude-opus-5-5' : null);
      columns.suggested.push(suggestionStatus === 'NONE' ? null : repeatTo(SUGGESTED, random.int(150, 400)));
      columns.suggestionStatus.push(suggestionStatus);
      columns.suggestionVersion.push(verified ? 1 : null);
      columns.adoptedVersion.push(adoption ? 1 : null);
      columns.status.push(falsePositive ? 'FALSE_POSITIVE' : 'OPEN');
      columns.adoption.push(adoption);
      columns.feedbackAt.push(adoption || falsePositive ? createdAt : null);
      columns.createdAt.push(createdAt);
      columns.hash.push(verified ? createHash('sha256').update(`perf-${serial}`).digest('hex') : null);
      serial++;
    }
  });
  for (let start = 0; start < serial; start += INSERT_BATCH) {
    const slice = <T>(values: T[]) => values.slice(start, start + INSERT_BATCH);
    await db.query(
      `INSERT INTO vulnerabilities
         (scan_id, scan_file_id, rule_code, severity, start_line, end_line, start_col, end_col, code_snippet, message,
          ai_verdict, ai_explanation, ai_model, suggested_code, suggestion_status, suggestion_version, adopted_version,
          status, adoption, feedback_at, created_at, ai_input_hash)
       SELECT * FROM unnest($1::bigint[], $2::bigint[], $3::text[], $4::text[], $5::int[], $6::int[], $7::int[], $8::int[],
                            $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[], $15::text[],
                            $16::int[], $17::int[], $18::text[], $19::text[], $20::timestamptz[], $21::timestamptz[],
                            $22::text[])`,
      Object.values(columns).map((values) => slice(values as unknown[])),
    );
  }

  // 점수·심각도 개수는 워커와 같은 함수로 계산한다.
  for (const { id } of completed) await refreshScanSummary(db, id);
  // 플래너 통계·가시성 맵을 채워 매번 같은 실행 계획에서 측정한다.
  await db.query('VACUUM ANALYZE users, projects, scans, scan_files, vulnerabilities');

  const largestSlot = counts.reduce((best, count, slot) => (count > (counts[best] ?? 0) ? slot : best), 0);
  return {
    userId,
    projectIds,
    scans: { total: scanIds.length, completed: completed.length, failed: scanIds.length - completed.length },
    files: insertedFiles.rows.length,
    vulnerabilities: serial,
    largestScan: { id: completed[largestSlot]?.id as number, vulnerabilities: counts[largestSlot] ?? 0 },
  };
}
