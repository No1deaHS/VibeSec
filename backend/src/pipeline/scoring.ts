import type { Queryable } from '../db/pool.js';

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

/** 보안 점수 = 100 − (Critical×10 + High×5 + Medium×2 + Low×0.5), 최저 0점 */
export function computeScore(counts: SeverityCounts): number {
  const penalty = counts.critical * 10 + counts.high * 5 + counts.medium * 2 + counts.low * 0.5;
  return Math.max(0, Math.round(100 - penalty));
}

/**
 * 스캔의 심각도별 개수와 점수를 다시 계산해 저장한다.
 * AI 가 오탐으로 판정(REJECTED)했거나 사용자가 오탐 신고(FALSE_POSITIVE)한 항목은 제외한다.
 */
export async function refreshScanSummary(
  db: Queryable,
  scanId: number,
): Promise<{ counts: SeverityCounts; score: number }> {
  const { rows } = await db.query<{ severity: string; count: number }>(
    `SELECT severity, COUNT(*)::int AS count
       FROM vulnerabilities
      WHERE scan_id = $1 AND ai_verdict <> 'REJECTED' AND status = 'OPEN'
      GROUP BY severity`,
    [scanId],
  );
  const counts: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const row of rows) {
    const key = row.severity.toLowerCase() as keyof SeverityCounts;
    if (key in counts) counts[key] = row.count;
  }
  const score = computeScore(counts);
  await db.query(
    `UPDATE scans
        SET critical_count = $2, high_count = $3, medium_count = $4, low_count = $5, score = $6
      WHERE id = $1`,
    [scanId, counts.critical, counts.high, counts.medium, counts.low, score],
  );
  return { counts, score };
}
