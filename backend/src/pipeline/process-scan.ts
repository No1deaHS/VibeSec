/**
 * 스캔 워커 본체: AST 분석 → AI 검증 → 결과 저장·점수 계산.
 * 같은 스캔을 여러 번 실행해도(재시도·중복 전달) 결과가 한 벌만 남도록 멱등하게 동작한다.
 */
import { createHash } from 'node:crypto';
import { type Db, withTransaction } from '../db/pool.js';
import { analyzeSource, type Finding } from '../scanner/analyzer.js';
import { collectRlsTables } from '../scanner/baas.js';
import type { Language } from '../scanner/languages.js';
import { getRule, type RuleCode, SEVERITY_RANK, type Severity } from '../scanner/rules.js';
import { maskSecrets } from '../scanner/secrets.js';
import { extractContext, extractSnippet } from '../scanner/snippet.js';
import { AI_CACHE_VERSION, type AiVerifier, type VerifyResult } from './ai-verifier.js';
import type { DependencyChecker } from './dependencies.js';
import { notifyScan } from './scan-events.js';
import { refreshScanSummary } from './scoring.js';
import { recheckSuggestion } from './suggestion-check.js';

export interface ProcessDeps {
  db: Db;
  verifier: AiVerifier | null;
  maxAiCalls: number;
  aiConcurrency?: number;
  /** 의존성 점검(OSV·npm). 없으면 건너뛴다 */
  dependencyChecker?: DependencyChecker | null;
  /** 스캔이 끝났을 때(완료·최종 실패) 부른다 — PR 스캔이면 코멘트 작업을 큐에 넣는다 */
  onScanFinished?: (scanId: number) => Promise<void>;
}

interface FileRow {
  id: number;
  path: string;
  language: Language;
  content: string;
}

interface Candidate {
  file: FileRow;
  finding: Finding;
  /** AI 에 보내는 취약 구간·주변 문맥 (시크릿 마스킹 완료) */
  snippet: string;
  context: string;
  /** AI 입력 해시 — 같으면 같은 판정을 쓴다 */
  key: string;
  ai: VerifyResult | null;
}

export type ProcessOutcome = 'COMPLETED' | 'SKIPPED';

const CONFIDENCE_RANK = { HIGH: 0, MEDIUM: 1, LOW: 2 } as const;

const byPriority = (a: Candidate, b: Candidate) =>
  SEVERITY_RANK[a.finding.severity] - SEVERITY_RANK[b.finding.severity] ||
  CONFIDENCE_RANK[a.finding.confidence] - CONFIDENCE_RANK[b.finding.confidence];

/**
 * AI 입력 해시: 규칙·언어·탐지 메시지·취약 구간·주변 문맥이 같으면 같은 키.
 * 문맥의 줄 번호는 빼서, 코드가 위아래로 밀리거나 같은 파일의 사본이어도 같은 판정을 쓴다.
 */
export function aiInputKey(input: {
  ruleCode: RuleCode;
  language: Language;
  message: string;
  snippet: string;
  context: string;
}): string {
  const context = input.context.replace(/^([> ]) *\d+ \| /gm, '$1');
  return createHash('sha256')
    .update([AI_CACHE_VERSION, input.ruleCode, input.language, input.message, input.snippet, context].join('\u0000'))
    .digest('hex');
}

/**
 * 같은 사용자의 이전 스캔에서 같은 입력·같은 모델로 받은 판정. 다른 사용자의 판정은 쓰지 않는다.
 * 구문 오류·재검사 실패 추천(INVALID)은 다시 요청하면 나아질 수 있어 재사용하지 않는다.
 */
async function cachedVerdicts(
  db: Db,
  scan: { id: number; userId: number },
  model: string,
  keys: string[],
): Promise<Map<string, VerifyResult>> {
  if (keys.length === 0) return new Map();
  const { rows } = await db.query<{
    ai_input_hash: string;
    ai_verdict: 'CONFIRMED' | 'REJECTED';
    severity: Severity;
    ai_explanation: string | null;
    ai_model: string;
    suggested_code: string | null;
    suggestion_status: 'VALID' | 'NONE';
    suggestion_error: string | null;
  }>(
    `SELECT DISTINCT ON (v.ai_input_hash) v.ai_input_hash, v.ai_verdict, v.severity, v.ai_explanation, v.ai_model,
            v.suggested_code, v.suggestion_status, v.suggestion_error
       FROM vulnerabilities v JOIN scans s ON s.id = v.scan_id
      WHERE s.user_id = $1 AND v.scan_id <> $2 AND v.ai_model = $3 AND v.ai_input_hash = ANY($4::text[])
        AND v.ai_verdict <> 'UNVERIFIED' AND v.suggestion_status <> 'INVALID'
      ORDER BY v.ai_input_hash, v.id DESC`,
    [scan.userId, scan.id, model, keys],
  );
  return new Map(
    rows.map((row) => [
      row.ai_input_hash,
      {
        verdict: row.ai_verdict,
        severity: row.severity,
        explanation: row.ai_explanation,
        suggestedCode: row.suggested_code,
        suggestionStatus: row.suggestion_status,
        suggestionError: row.suggestion_error,
        model: row.ai_model,
      },
    ]),
  );
}

/** 동시에 limit 개까지만 실행한다 (AI 호출·GitHub 파일 내려받기) */
export async function mapLimit<T>(items: T[], limit: number, fn: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const item = items[next++] as T;
      await fn(item);
    }
  });
  await Promise.all(runners);
}

async function setStage(db: Db, scanId: number, stage: 'AST' | 'AI' | 'SCORE'): Promise<void> {
  await db.query('UPDATE scans SET stage = $2 WHERE id = $1', [scanId, stage]);
  await notifyScan(db, { scanId });
}

export async function processScan(scanId: number, deps: ProcessDeps): Promise<ProcessOutcome> {
  const { db } = deps;
  const started = await db.query<{ ai_enabled: boolean; user_id: number; dependency_check: boolean }>(
    `UPDATE scans
        SET status = 'RUNNING', stage = 'AST', started_at = COALESCE(started_at, now()), error_message = NULL
      WHERE id = $1 AND status IN ('QUEUED', 'RUNNING')
      RETURNING ai_enabled, user_id, dependency_check`,
    [scanId],
  );
  // 이미 끝났거나 삭제된 스캔
  const scan = started.rows[0];
  if (!scan) return 'SKIPPED';
  await notifyScan(db, { scanId });

  // 재시도라면 이전 시도의 부분 결과를 지우고 다시 만든다.
  await db.query('DELETE FROM vulnerabilities WHERE scan_id = $1', [scanId]);
  const files = (
    await db.query<FileRow>(
      `SELECT id, path, language, content
         FROM scan_files
        WHERE scan_id = $1 AND status <> 'SKIPPED' AND content IS NOT NULL
        ORDER BY id`,
      [scanId],
    )
  ).rows;

  // 1) AST 분석 — 마이그레이션이 여러 파일이면 다른 파일에서 RLS 를 켠 테이블도 함께 본다.
  const project = {
    rlsTables: collectRlsTables(files.filter((f) => f.path.toLowerCase().endsWith('.sql')).map((f) => f.content)),
  };
  const candidates: Candidate[] = [];
  for (const file of files) {
    const result = analyzeSource(file.path, file.content, file.language, project);
    await db.query('UPDATE scan_files SET status = $2, skip_reason = $3 WHERE id = $1', [
      file.id,
      result.parseError ? 'FAILED' : 'ANALYZED',
      result.parseError ? result.parseError.slice(0, 200) : null,
    ]);
    for (const finding of result.findings) {
      const snippet = extractSnippet(file.content, finding.startLine, finding.endLine);
      const context = extractContext(file.content, finding.startLine, finding.endLine);
      const key = aiInputKey({ ...finding, language: file.language, snippet, context });
      candidates.push({ file, finding, snippet, context, key, ai: null });
    }
  }

  // 1-2) 의존성 점검 — package.json 의 패키지 이름·버전만 외부(OSV.dev·npm)에 조회한다. 조회 실패는 건너뛴다.
  if (scan.dependency_check && deps.dependencyChecker) {
    const byPath = new Map(files.map((f) => [f.path, f]));
    for (const { path, finding } of await deps.dependencyChecker.check(files)) {
      const file = byPath.get(path);
      if (!file) continue;
      const snippet = extractSnippet(file.content, finding.startLine, finding.endLine);
      const context = extractContext(file.content, finding.startLine, finding.endLine);
      const key = aiInputKey({ ...finding, language: file.language, snippet, context });
      candidates.push({ file, finding, snippet, context, key, ai: null });
    }
  }

  // 2) AI 검증. 사용자가 AI 검증을 끈 스캔은 외부로 보내지 않는다.
  //    같은 입력의 후보는 한 묶음으로 AI 를 한 번만 부르고, 같은 사용자의 이전 판정이 있으면 재사용한다.
  //    남은 묶음은 심각도·신뢰도 순으로 호출 상한까지만 보낸다.
  await setStage(db, scanId, 'AI');
  const verifier = scan.ai_enabled ? deps.verifier : null;
  if (verifier && candidates.length > 0) {
    const groups = new Map<string, Candidate[]>(); // 우선순위 순으로 넣으므로 묶음도 그 순서
    // 외부 데이터로 판정한 의존성 결과는 코드만 보는 AI 가 판단할 수 없어 보내지 않는다.
    const reviewable = candidates.filter((c) => !getRule(c.finding.ruleCode).external);
    for (const candidate of reviewable.sort(byPriority)) {
      const group = groups.get(candidate.key);
      if (group) group.push(candidate);
      else groups.set(candidate.key, [candidate]);
    }
    const cached = await cachedVerdicts(db, { id: scanId, userId: scan.user_id }, verifier.model, [...groups.keys()]);
    const uncached: Candidate[][] = [];
    for (const [key, group] of groups) {
      const hit = cached.get(key);
      if (!hit) uncached.push(group);
      else for (const candidate of group) candidate.ai = hit;
    }
    const targets = uncached.slice(0, Math.max(0, deps.maxAiCalls));
    let done = 0;
    await notifyScan(db, { scanId, done, total: targets.length });
    await mapLimit(targets, deps.aiConcurrency ?? 3, async (group) => {
      const lead = group[0] as Candidate;
      const { file, finding } = lead;
      const result = await verifier.verify(
        {
          ruleCode: finding.ruleCode,
          path: file.path,
          language: file.language,
          startLine: finding.startLine,
          endLine: finding.endLine,
          message: finding.message,
          snippet: lead.snippet,
          context: lead.context,
          recheck: (code) =>
            recheckSuggestion(
              {
                path: file.path,
                language: file.language,
                content: file.content,
                ruleCode: finding.ruleCode,
                startLine: finding.startLine,
                endLine: finding.endLine,
              },
              code,
            ),
        },
        finding.severity,
      );
      for (const candidate of group) candidate.ai = result;
      await notifyScan(db, { scanId, done: ++done, total: targets.length });
    });
  }

  // 3) 저장 + 점수
  await setStage(db, scanId, 'SCORE');
  await withTransaction(db, async (client) => {
    for (const { file, finding, snippet, key, ai } of candidates) {
      const verified = ai !== null && ai.verdict !== 'UNVERIFIED';
      const inserted = await client.query<{ id: number }>(
        `INSERT INTO vulnerabilities
           (scan_id, scan_file_id, rule_code, severity, start_line, end_line, start_col, end_col,
            code_snippet, message, ai_verdict, ai_explanation, ai_model, suggested_code, suggestion_status, suggestion_error,
            suggestion_version, ai_input_hash)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
         RETURNING id`,
        [
          scanId,
          file.id,
          finding.ruleCode,
          ai && ai.verdict !== 'UNVERIFIED' ? ai.severity : finding.severity,
          finding.startLine,
          finding.endLine,
          finding.startCol,
          finding.endCol,
          snippet,
          finding.message,
          ai?.verdict ?? 'UNVERIFIED',
          ai?.explanation ?? null,
          ai?.model ?? null,
          ai?.suggestedCode ?? null,
          ai?.suggestionStatus ?? 'NONE',
          ai?.suggestionError ?? null,
          verified ? 1 : null,
          verifier ? key : null,
        ],
      );
      // AI 가 판정한 항목은 추천 1번 버전을 남긴다 (재생성 이력의 시작)
      if (verified && ai) {
        await client.query(
          `INSERT INTO suggestions (vulnerability_id, version, status, code, explanation, error, model, finished_at)
           VALUES ($1, 1, $2, $3, $4, $5, $6, now())`,
          [inserted.rows[0]?.id, ai.suggestionStatus, ai.suggestedCode, ai.explanation, ai.suggestionError, ai.model],
        );
      }
    }
    // 분석이 끝난 원문은 비밀번호·키 값을 가려서 보관한다. (하이라이팅에는 지장 없고, 실제 시크릿이 7일간 남지 않음)
    // 완료 트랜잭션 안에서 바꾸므로, 중간에 실패해 재시도할 때는 마스킹 전 원문으로 다시 분석한다.
    for (const file of files) {
      const masked = maskSecrets(file.content);
      if (masked !== file.content) {
        await client.query('UPDATE scan_files SET content = $2 WHERE id = $1', [file.id, masked]);
      }
    }
    await refreshScanSummary(client, scanId);
    await client.query(`UPDATE scans SET status = 'COMPLETED', stage = NULL, finished_at = now() WHERE id = $1`, [
      scanId,
    ]);
  });
  await notifyScan(db, { scanId });
  return 'COMPLETED';
}

/** 재시도가 남아 있으면 QUEUED 로 되돌리고 사유를 남긴다. */
export async function markScanRetrying(db: Db, scanId: number, reason: string): Promise<void> {
  await db.query(
    `UPDATE scans SET status = 'QUEUED', stage = NULL, error_message = $2
      WHERE id = $1 AND status IN ('QUEUED', 'RUNNING')`,
    [scanId, `재시도 대기: ${reason}`.slice(0, 1_000)],
  );
  await notifyScan(db, { scanId });
}

export async function markScanFailed(db: Db, scanId: number, reason: string): Promise<void> {
  await db.query(
    `UPDATE scans SET status = 'FAILED', stage = NULL, error_message = $2, finished_at = now()
      WHERE id = $1 AND status IN ('QUEUED', 'RUNNING')`,
    [scanId, reason.slice(0, 1_000)],
  );
  await notifyScan(db, { scanId });
}

export async function scanExists(db: Db, scanId: number): Promise<boolean> {
  const { rowCount } = await db.query('SELECT 1 FROM scans WHERE id = $1', [scanId]);
  return (rowCount ?? 0) > 0;
}
