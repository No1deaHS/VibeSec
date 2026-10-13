/**
 * 보고서(HTML·SARIF) 공통 데이터: 스캔 요약·파일·탐지 결과를 한 번에 읽는다.
 * 원문 대신 저장된 스니펫(시크릿 마스킹 완료)만 쓴다.
 */
import type { Db } from '../db/pool.js';
import { notFound } from '../lib/errors.js';
import { SEVERITY_RANK, type Severity } from '../scanner/rules.js';

export interface ReportScan {
  id: number;
  name: string;
  status: string;
  score: number | null;
  counts: { critical: number; high: number; medium: number; low: number };
  fileCount: number;
  queuedAt: Date;
  startedAt: Date | null;
  finishedAt: Date | null;
  projectName: string | null;
  /** 사용자가 AI 검증을 끄고 올린 스캔이면 false */
  aiEnabled: boolean;
}

export interface ReportFile {
  path: string;
  language: string;
  status: string;
  skipReason: string | null;
}

export interface ReportFinding {
  id: number;
  ruleCode: string;
  severity: Severity;
  path: string;
  startLine: number;
  endLine: number;
  startCol: number | null;
  endCol: number | null;
  message: string;
  codeSnippet: string;
  aiVerdict: 'CONFIRMED' | 'REJECTED' | 'UNVERIFIED';
  aiExplanation: string | null;
  aiModel: string | null;
  suggestedCode: string | null;
  suggestionStatus: 'VALID' | 'INVALID' | 'NONE';
  status: 'OPEN' | 'FALSE_POSITIVE';
  adoption: 'ACCEPTED' | 'REJECTED' | null;
}

export interface ReportData {
  scan: ReportScan;
  files: ReportFile[];
  /** 심각도 → 경로 → 줄 순 */
  findings: ReportFinding[];
  generatedAt: Date;
}

/** 점수에 반영되는 미해결 항목 (AI 오탐 판정·사용자 오탐 신고 제외) */
export const isOpen = (f: ReportFinding) => f.aiVerdict !== 'REJECTED' && f.status === 'OPEN';

export async function loadReportData(db: Db, scanId: number, userId: number): Promise<ReportData> {
  const scanRows = await db.query<{
    id: number;
    name: string;
    status: string;
    score: number | null;
    critical_count: number;
    high_count: number;
    medium_count: number;
    low_count: number;
    file_count: number;
    queued_at: Date;
    started_at: Date | null;
    finished_at: Date | null;
    project_name: string | null;
    ai_enabled: boolean;
  }>(
    `SELECT s.id, s.name, s.status, s.score, s.critical_count, s.high_count, s.medium_count, s.low_count,
            s.file_count, s.queued_at, s.started_at, s.finished_at, s.ai_enabled, p.name AS project_name
       FROM scans s LEFT JOIN projects p ON p.id = s.project_id
      WHERE s.id = $1 AND s.user_id = $2`,
    [scanId, userId],
  );
  const row = scanRows.rows[0];
  if (!row) throw notFound('스캔');

  const [files, findings] = await Promise.all([
    db.query<{ path: string; language: string; status: string; skip_reason: string | null }>(
      'SELECT path, language, status, skip_reason FROM scan_files WHERE scan_id = $1 ORDER BY path',
      [scanId],
    ),
    db.query<{
      id: number;
      rule_code: string;
      severity: Severity;
      path: string;
      start_line: number;
      end_line: number;
      start_col: number | null;
      end_col: number | null;
      message: string;
      code_snippet: string;
      ai_verdict: ReportFinding['aiVerdict'];
      ai_explanation: string | null;
      ai_model: string | null;
      suggested_code: string | null;
      suggestion_status: ReportFinding['suggestionStatus'];
      status: ReportFinding['status'];
      adoption: ReportFinding['adoption'];
    }>(
      `SELECT v.id, v.rule_code, v.severity, f.path, v.start_line, v.end_line, v.start_col, v.end_col, v.message,
              v.code_snippet, v.ai_verdict, v.ai_explanation, v.ai_model, v.suggested_code, v.suggestion_status,
              v.status, v.adoption
         FROM vulnerabilities v JOIN scan_files f ON f.id = v.scan_file_id
        WHERE v.scan_id = $1`,
      [scanId],
    ),
  ]);

  return {
    scan: {
      id: row.id,
      name: row.name,
      status: row.status,
      score: row.score,
      counts: { critical: row.critical_count, high: row.high_count, medium: row.medium_count, low: row.low_count },
      fileCount: row.file_count,
      queuedAt: row.queued_at,
      startedAt: row.started_at,
      finishedAt: row.finished_at,
      projectName: row.project_name,
      aiEnabled: row.ai_enabled,
    },
    files: files.rows.map((f) => ({ path: f.path, language: f.language, status: f.status, skipReason: f.skip_reason })),
    findings: findings.rows
      .map(
        (v): ReportFinding => ({
          id: v.id,
          ruleCode: v.rule_code,
          severity: v.severity,
          path: v.path,
          startLine: v.start_line,
          endLine: v.end_line,
          startCol: v.start_col,
          endCol: v.end_col,
          message: v.message,
          codeSnippet: v.code_snippet,
          aiVerdict: v.ai_verdict,
          aiExplanation: v.ai_explanation,
          aiModel: v.ai_model,
          suggestedCode: v.suggested_code,
          suggestionStatus: v.suggestion_status,
          status: v.status,
          adoption: v.adoption,
        }),
      )
      .sort(
        (a, b) =>
          SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
          a.path.localeCompare(b.path) ||
          a.startLine - b.startLine,
      ),
    generatedAt: new Date(),
  };
}
