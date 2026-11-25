import type { Db } from '../db/pool.js';
import type { ScanQueue } from './queue.js';

/** Webhook 전달 기록 보관 기간 (GitHub 재전송은 3일 안에만 가능해 그보다 넉넉하게) */
const WEBHOOK_RETENTION_DAYS = 30;

/**
 * 주기 작업
 * 1) 큐 등록에 실패해 QUEUED 로 남은 스캔·Webhook 전달을 다시 큐에 넣는다 (jobId 로 중복 등록은 무시됨).
 * 2) 보관 기간이 지난 업로드 원문을 지운다 (탐지 결과·스니펫은 유지).
 * 3) 오래된 Webhook 전달 기록과 만료된 GitHub 연결 state 를 지운다.
 */
export async function runMaintenance(
  db: Db,
  queue: ScanQueue,
  retentionDays: number,
): Promise<{ requeued: number; purged: number }> {
  const stale = await db.query<{ id: number }>(
    `SELECT id FROM scans WHERE status = 'QUEUED' AND queued_at < now() - interval '2 minutes' ORDER BY id LIMIT 100`,
  );
  for (const { id } of stale.rows) await queue.enqueue(id);
  const staleEvents = await db.query<{ delivery_id: string; run: number }>(
    `SELECT delivery_id, run FROM webhook_events
      WHERE status = 'QUEUED' AND received_at < now() - interval '2 minutes' ORDER BY received_at LIMIT 100`,
  );
  for (const { delivery_id, run } of staleEvents.rows) await queue.enqueueGithubEvent(delivery_id, run);
  await db.query('DELETE FROM webhook_events WHERE received_at < now() - make_interval(days => $1)', [
    WEBHOOK_RETENTION_DAYS,
  ]);
  await db.query('DELETE FROM github_link_states WHERE expires_at < now()');

  const purged = await db.query(
    `UPDATE scan_files f SET content = NULL
       FROM scans s
      WHERE f.scan_id = s.id AND f.content IS NOT NULL
        AND s.finished_at < now() - make_interval(days => $1)`,
    [retentionDays],
  );
  // 만료된 Refresh Token 은 재사용 감지에도 쓸모가 없으므로 하루 지나면 지운다.
  await db.query(`DELETE FROM refresh_tokens WHERE expires_at < now() - interval '1 day'`);
  return { requeued: (stale.rowCount ?? 0) + (staleEvents.rowCount ?? 0), purged: purged.rowCount ?? 0 };
}
