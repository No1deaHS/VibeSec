/**
 * 스캔 워커 본체: AST 분석 → AI 검증 → 결과 저장·점수 계산.
 * 같은 스캔을 여러 번 실행해도(재시도·중복 전달) 결과가 한 벌만 남도록 멱등하게 동작한다.
 */
import { type Db, withTransaction } from '../db/pool.js';
import { analyzeSource, type Finding } from '../scanner/analyzer.js';
import type { Language } from '../scanner/languages.js';
import { SEVERITY_RANK } from '../scanner/rules.js';
import { maskSecrets } from '../scanner/secrets.js';
import { extractContext, extractSnippet } from '../scanner/snippet.js';
import type { AiVerifier, VerifyResult } from './ai-verifier.js';
import { notifyScan } from './scan-events.js';
import { refreshScanSummary } from './scoring.js';

export interface ProcessDeps {
  db: Db;
  verifier: AiVerifier | null;
  maxAiCalls: number;
  aiConcurrency?: number;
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
  ai: VerifyResult | null;
}

export type ProcessOutcome = 'COMPLETED' | 'SKIPPED';

const CONFIDENCE_RANK = { HIGH: 0, MEDIUM: 1, LOW: 2 } as const;

async function mapLimit<T>(items: T[], limit: number, fn: (item: T) => Promise<void>): Promise<void> {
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
  const started = await db.query<{ ai_enabled: boolean }>(
    `UPDATE scans
        SET status = 'RUNNING', stage = 'AST', started_at = COALESCE(started_at, now()), error_message = NULL
      WHERE id = $1 AND status IN ('QUEUED', 'RUNNING')
      RETURNING ai_enabled`,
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

  // 1) AST 분석
  const candidates: Candidate[] = [];
  for (const file of files) {
    const result = analyzeSource(file.path, file.content, file.language);
    await db.query('UPDATE scan_files SET status = $2, skip_reason = $3 WHERE id = $1', [
      file.id,
      result.parseError ? 'FAILED' : 'ANALYZED',
      result.parseError ? result.parseError.slice(0, 200) : null,
    ]);
    for (const finding of result.findings) candidates.push({ file, finding, ai: null });
  }

  // 2) AI 검증 — 심각도·신뢰도 순으로 호출 상한까지만. 사용자가 AI 검증을 끈 스캔은 외부로 보내지 않는다.
  await setStage(db, scanId, 'AI');
  const verifier = scan.ai_enabled ? deps.verifier : null;
  if (verifier && deps.maxAiCalls > 0 && candidates.length > 0) {
    const targets = [...candidates]
      .sort(
        (a, b) =>
          SEVERITY_RANK[a.finding.severity] - SEVERITY_RANK[b.finding.severity] ||
          CONFIDENCE_RANK[a.finding.confidence] - CONFIDENCE_RANK[b.finding.confidence],
      )
      .slice(0, deps.maxAiCalls);
    let done = 0;
    await notifyScan(db, { scanId, done, total: targets.length });
    await mapLimit(targets, deps.aiConcurrency ?? 3, async (candidate) => {
      const { file, finding } = candidate;
      candidate.ai = await verifier.verify(
        {
          ruleCode: finding.ruleCode,
          path: file.path,
          language: file.language,
          startLine: finding.startLine,
          endLine: finding.endLine,
          message: finding.message,
          snippet: extractSnippet(file.content, finding.startLine, finding.endLine),
          context: extractContext(file.content, finding.startLine, finding.endLine),
        },
        finding.severity,
      );
      await notifyScan(db, { scanId, done: ++done, total: targets.length });
    });
  }

  // 3) 저장 + 점수
  await setStage(db, scanId, 'SCORE');
  await withTransaction(db, async (client) => {
    for (const { file, finding, ai } of candidates) {
      const verified = ai !== null && ai.verdict !== 'UNVERIFIED';
      const inserted = await client.query<{ id: number }>(
        `INSERT INTO vulnerabilities
           (scan_id, scan_file_id, rule_code, severity, start_line, end_line, start_col, end_col,
            code_snippet, message, ai_verdict, ai_explanation, ai_model, suggested_code, suggestion_status, suggestion_error,
            suggestion_version)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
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
          extractSnippet(file.content, finding.startLine, finding.endLine),
          finding.message,
          ai?.verdict ?? 'UNVERIFIED',
          ai?.explanation ?? null,
          ai?.model ?? null,
          ai?.suggestedCode ?? null,
          ai?.suggestionStatus ?? 'NONE',
          ai?.suggestionError ?? null,
          verified ? 1 : null,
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
