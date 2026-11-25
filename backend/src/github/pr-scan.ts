/**
 * GitHub 이벤트 처리 (워커).
 * 1) PR 열림·커밋 추가 → 설치 토큰으로 바뀐 파일만 내려받아 연결한 사용자의 스캔을 만든다 (기존 스캔 파이프라인으로 분석)
 * 2) 스캔이 끝나면 PR 코멘트를 작성하거나, 이미 단 코멘트를 갱신한다
 * 3) 설치 삭제·일시 중지 → 연결 정리
 * 재시도·중복 전달에도 스캔과 코멘트가 한 벌만 남도록 멱등하게 동작한다.
 */
import { type Db, withTransaction } from '../db/pool.js';
import { mapLimit } from '../pipeline/process-scan.js';
import type { ScanQueue } from '../pipeline/queue.js';
import {
  FILE_TOO_LARGE,
  insertScan,
  normalizeUploadPath,
  type ScanFileInput,
  skippedFile,
  toScanFile,
} from '../pipeline/scan-input.js';
import { classifyFile, type Language, MAX_FILE_BYTES } from '../scanner/languages.js';
import type { GitHubClient, RepoRef } from './client.js';
import { COMMENT_MARKER, type CommentFinding, renderNoticeComment, renderScanComment } from './comment.js';
import type { PullRequestEventData } from './webhook.js';

type Logger = {
  info: (obj: object, msg?: string) => void;
  error: (obj: object, msg?: string) => void;
};

export interface GithubWorkerDeps {
  db: Db;
  client: GitHubClient;
  queue: Pick<ScanQueue, 'enqueue' | 'enqueueGithubComment'>;
  /** 결과 화면 링크의 기준 주소 */
  publicUrl: string;
  /** App 봇 계정(<slug>[bot])으로 우리 코멘트를 알아본다 */
  slug: string;
  uploadMaxFiles: number;
  uploadMaxBytes: number;
  scansPerHour: number;
  /** 서버에 AI 키가 있는지 (코멘트에 AI 검증 여부 표시) */
  aiAvailable: boolean;
  logger?: Logger;
}

export interface EventOutcome {
  status: 'PROCESSED' | 'IGNORED';
  note: string;
  scanId?: number;
}

interface EventRow {
  event: string;
  action: string | null;
  installation_id: number | null;
  payload: unknown;
  status: string;
  received_at: Date;
}

/** 코멘트에 보여 줄 주요 취약점 수 */
const TOP_FINDINGS = 5;
/** 파일 내려받기 동시 요청 수 */
const DOWNLOAD_CONCURRENCY = 5;

const repoRef = (fullName: string): RepoRef => {
  const slash = fullName.indexOf('/');
  return { owner: fullName.slice(0, slash), name: fullName.slice(slash + 1) };
};

// ── Webhook 이벤트 ─────────────────────────────────────────

export async function handleGithubEvent(deliveryId: string, deps: GithubWorkerDeps): Promise<EventOutcome | 'SKIPPED'> {
  const { rows } = await deps.db.query<EventRow>(
    `SELECT event, action, installation_id, payload, status, received_at
       FROM webhook_events WHERE delivery_id = $1`,
    [deliveryId],
  );
  const event = rows[0];
  if (!event || event.status !== 'QUEUED') return 'SKIPPED'; // 이미 처리했거나 정리된 전달

  let outcome: EventOutcome;
  if (event.event === 'pull_request') outcome = await handlePullRequest(deliveryId, event, deps);
  else if (event.event === 'installation') outcome = await handleInstallation(event, deps.db);
  else outcome = { status: 'IGNORED', note: '처리하지 않는 이벤트' };

  await deps.db.query(
    `UPDATE webhook_events SET status = $2, note = $3, scan_id = $4, processed_at = now()
      WHERE delivery_id = $1`,
    [deliveryId, outcome.status, outcome.note.slice(0, 300), outcome.scanId ?? null],
  );
  deps.logger?.info(
    { deliveryId, event: event.event, action: event.action, installationId: event.installation_id, ...outcome },
    'GitHub 이벤트 처리',
  );
  return outcome;
}

export async function markEventFailed(db: Db, deliveryId: string, reason: string): Promise<void> {
  await db.query(
    `UPDATE webhook_events SET status = 'FAILED', note = $2, processed_at = now()
      WHERE delivery_id = $1 AND status = 'QUEUED'`,
    [deliveryId, reason.slice(0, 300)],
  );
}

async function handleInstallation(event: EventRow, db: Db): Promise<EventOutcome> {
  const id = event.installation_id;
  switch (event.action) {
    case 'deleted': {
      // 스캔 기록은 사용자의 것이므로 남기고 연결만 지운다.
      const { rowCount } = await db.query('DELETE FROM github_installations WHERE installation_id = $1', [id]);
      return { status: 'PROCESSED', note: rowCount ? 'App 설치 삭제 — 연결 해제' : 'App 설치 삭제 (연결 없음)' };
    }
    case 'suspend':
      await db.query('UPDATE github_installations SET suspended_at = now() WHERE installation_id = $1', [id]);
      return { status: 'PROCESSED', note: '설치 일시 중지' };
    case 'unsuspend':
      await db.query('UPDATE github_installations SET suspended_at = NULL WHERE installation_id = $1', [id]);
      return { status: 'PROCESSED', note: '설치 일시 중지 해제' };
    default:
      return { status: 'PROCESSED', note: '새 설치 (VibeSec 설정 화면에서 연결해야 PR 을 스캔)' };
  }
}

interface LinkRow {
  user_id: number;
  ai_enabled: boolean;
  dependency_check: boolean;
  suspended_at: Date | null;
}

async function handlePullRequest(deliveryId: string, event: EventRow, deps: GithubWorkerDeps): Promise<EventOutcome> {
  const { db } = deps;
  const pr = event.payload as PullRequestEventData;
  const installationId = event.installation_id as number;

  const link = (
    await db.query<LinkRow>(
      'SELECT user_id, ai_enabled, dependency_check, suspended_at FROM github_installations WHERE installation_id = $1',
      [installationId],
    )
  ).rows[0];
  // 연결되지 않은 설치(누군가 App 만 설치)의 PR 은 내려받지도 스캔하지도 않는다.
  if (!link) return { status: 'IGNORED', note: 'VibeSec 사용자에 연결되지 않은 설치' };
  if (link.suspended_at) return { status: 'IGNORED', note: '일시 중지된 설치' };

  // PR 의 마지막 커밋 기록. 더 늦게 받은 이벤트(새 커밋)가 이미 있으면 이 커밋은 건너뛴다.
  const latest = await db.query(
    `INSERT INTO github_pull_requests (repo_id, pr_number, repo_full_name, head_sha, head_received_at)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (repo_id, pr_number) DO UPDATE
        SET head_sha = EXCLUDED.head_sha, head_received_at = EXCLUDED.head_received_at,
            repo_full_name = EXCLUDED.repo_full_name
      WHERE github_pull_requests.head_received_at <= EXCLUDED.head_received_at`,
    [pr.repo.id, pr.number, pr.repo.fullName, pr.headSha, event.received_at],
  );
  if (!latest.rowCount) return { status: 'IGNORED', note: '더 새 커밋의 이벤트를 이미 받음' };

  // 같은 커밋을 이미 스캔했으면(다시 열림·재시도) 다시 스캔하지 않고 그 결과로 코멘트만 갱신한다.
  const existing = (
    await db.query<{ id: number; status: string }>(
      `SELECT s.id, s.status FROM github_pull_scans g JOIN scans s ON s.id = g.scan_id
        WHERE g.repo_id = $1 AND g.pr_number = $2 AND g.head_sha = $3 AND s.user_id = $4
        ORDER BY s.id DESC LIMIT 1`,
      [pr.repo.id, pr.number, pr.headSha, link.user_id],
    )
  ).rows[0];
  if (existing) {
    if (existing.status === 'QUEUED' || existing.status === 'RUNNING') await deps.queue.enqueue(existing.id);
    else await deps.queue.enqueueGithubComment(existing.id, deliveryId);
    return { status: 'PROCESSED', note: '같은 커밋의 스캔 재사용', scanId: existing.id };
  }

  const target = { installationId, repoId: pr.repo.id, repo: repoRef(pr.repo.fullName), number: pr.number };

  // 공개 저장소에 PR 을 마구 열어 AI 비용을 쓰게 하는 것을 막는다.
  const recent = await db.query<{ n: number }>(
    `SELECT COUNT(*)::int AS n FROM github_pull_scans g JOIN scans s ON s.id = g.scan_id
      WHERE s.user_id = $1 AND s.queued_at > now() - interval '1 hour'`,
    [link.user_id],
  );
  if ((recent.rows[0]?.n ?? 0) >= deps.scansPerHour) {
    await upsertPrComment(
      deps,
      { ...target, headSha: pr.headSha },
      renderNoticeComment(
        `⏸️ 시간당 PR 스캔 한도(${deps.scansPerHour}회)를 넘어 이번 커밋은 스캔하지 않았습니다. 잠시 뒤 커밋을 추가하면 다시 스캔합니다.`,
        pr.headSha,
      ),
    );
    return { status: 'IGNORED', note: '시간당 PR 스캔 한도 초과' };
  }

  const token = await deps.client.installationToken(installationId, [pr.repo.id]);
  const { files, truncated } = await downloadPullFiles(deps, token, target.repo, pr.number);
  if (!files.some((f) => f.status === 'PENDING')) {
    await upsertPrComment(
      deps,
      { ...target, headSha: pr.headSha },
      renderNoticeComment(
        'ℹ️ 이번 변경에는 VibeSec 이 분석하는 파일(.js·.ts·.html·.env·.json·.sql 등)이 없습니다.',
        pr.headSha,
      ),
    );
    return { status: 'PROCESSED', note: '분석할 파일 없음' };
  }

  // 연결한 사용자의 스캔으로 저장하고, 저장소 이름의 프로젝트로 묶어 점수 추이에 보이게 한다.
  const scanName = `${pr.repo.fullName.slice(0, 70)} #${pr.number} (${pr.headSha.slice(0, 7)})`;
  const scanId = await withTransaction(db, async (client) => {
    const id = await insertScan(client, {
      userId: link.user_id,
      name: scanName,
      projectName: pr.repo.fullName.slice(0, 100),
      aiEnabled: link.ai_enabled,
      dependencyCheck: link.dependency_check,
      files,
    });
    await client.query(
      `INSERT INTO github_pull_scans
         (scan_id, installation_id, repo_id, repo_full_name, pr_number, pr_url, head_sha, changed_files, truncated)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [id, installationId, pr.repo.id, pr.repo.fullName, pr.number, pr.prUrl, pr.headSha, files.length, truncated],
    );
    return id;
  });
  await deps.queue.enqueue(scanId);
  return { status: 'PROCESSED', note: `스캔 요청 (파일 ${files.length}개)`, scanId };
}

/**
 * PR 에서 바뀐 파일(삭제 제외)을 업로드와 같은 규칙으로 고른다.
 * 지원하지 않는 형식은 내려받지 않고, 512KB 를 넘는 파일은 받다가 멈추며, 전체 크기·개수 제한도 업로드와 같다.
 */
async function downloadPullFiles(
  deps: GithubWorkerDeps,
  token: string,
  repo: RepoRef,
  number: number,
): Promise<{ files: ScanFileInput[]; truncated: boolean }> {
  const { files: entries, truncated } = await deps.client.listPullFiles(token, repo, number, deps.uploadMaxFiles);
  const files: ScanFileInput[] = [];
  const downloads: Array<{ slot: number; path: string; sha: string; language: Language }> = [];
  const seen = new Set<string>();
  for (const entry of entries) {
    const path = normalizeUploadPath(entry.filename);
    if (!path || seen.has(path)) continue;
    seen.add(path);
    const { language, skipReason } = classifyFile(path);
    if (!language) files.push(skippedFile(path, 'unknown', skipReason));
    else if (!entry.sha) files.push(skippedFile(path, language, '내용을 가져올 수 없는 파일'));
    else {
      downloads.push({ slot: files.length, path, sha: entry.sha, language });
      files.push(skippedFile(path, language, null)); // 내려받은 뒤 채운다
    }
  }

  const totalLimit = `변경 파일 전체 크기 제한(${Math.round(deps.uploadMaxBytes / 1024 / 1024)}MB)을 넘음`;
  let used = 0;
  await mapLimit(downloads, DOWNLOAD_CONCURRENCY, async (item) => {
    if (used >= deps.uploadMaxBytes) {
      files[item.slot] = skippedFile(item.path, item.language, totalLimit);
      return;
    }
    const blob = await deps.client.getBlob(token, repo, item.sha, MAX_FILE_BYTES);
    if (!blob) {
      files[item.slot] = skippedFile(item.path, item.language, FILE_TOO_LARGE);
      return;
    }
    if (used + blob.length > deps.uploadMaxBytes) {
      files[item.slot] = skippedFile(item.path, item.language, totalLimit);
      return;
    }
    used += blob.length;
    files[item.slot] = toScanFile(item.path, blob.toString('utf8'));
  });
  return { files, truncated };
}

// ── PR 코멘트 ──────────────────────────────────────────────

interface CommentTarget {
  installationId: number;
  repoId: number;
  repo: RepoRef;
  number: number;
  headSha: string;
}

/**
 * 우리 코멘트를 갱신하거나 새로 단다.
 * PR 행을 잠가 같은 PR 의 코멘트 작업이 동시에 돌아도 코멘트가 둘이 되지 않게 하고,
 * 그사이 새 커밋을 받았으면(head_sha 가 다르면) 이전 커밋의 결과로 덮어쓰지 않는다.
 */
export async function upsertPrComment(
  deps: GithubWorkerDeps,
  target: CommentTarget,
  body: string,
): Promise<'CREATED' | 'UPDATED' | 'SUPERSEDED'> {
  return withTransaction(deps.db, async (client) => {
    const state = (
      await client.query<{ head_sha: string; comment_id: number | null }>(
        'SELECT head_sha, comment_id FROM github_pull_requests WHERE repo_id = $1 AND pr_number = $2 FOR UPDATE',
        [target.repoId, target.number],
      )
    ).rows[0];
    if (!state || state.head_sha !== target.headSha) return 'SUPERSEDED';

    const token = await deps.client.installationToken(target.installationId, [target.repoId]);
    // 1) 기억해 둔 코멘트 수정 2) 없으면(지워졌거나 DB 를 복구했으면) 숨은 표식으로 찾기 3) 그래도 없으면 새로 달기
    let commentId = state.comment_id;
    let result: 'CREATED' | 'UPDATED' = 'UPDATED';
    if (commentId && !(await deps.client.updateIssueComment(token, target.repo, commentId, body))) commentId = null;
    if (!commentId) {
      const bot = `${deps.slug}[bot]`.toLowerCase();
      const ours = (await deps.client.listIssueComments(token, target.repo, target.number)).find(
        (c) => c.body.includes(COMMENT_MARKER) && (c.appId === deps.client.appId || c.userLogin?.toLowerCase() === bot),
      );
      if (ours && (await deps.client.updateIssueComment(token, target.repo, ours.id, body))) {
        commentId = ours.id;
      } else {
        commentId = await deps.client.createIssueComment(token, target.repo, target.number, body);
        result = 'CREATED';
      }
    }
    await client.query('UPDATE github_pull_requests SET comment_id = $3 WHERE repo_id = $1 AND pr_number = $2', [
      target.repoId,
      target.number,
      commentId,
    ]);
    return result;
  });
}

interface CommentScanRow {
  user_id: number;
  status: string;
  score: number | null;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  ai_enabled: boolean;
  installation_id: number;
  repo_id: number;
  repo_full_name: string;
  pr_number: number;
  head_sha: string;
  changed_files: number;
  truncated: boolean;
  analyzed_files: number;
}

/** 끝난 PR 스캔의 결과로 코멘트를 작성·갱신한다. */
export async function publishScanComment(
  scanId: number,
  deps: GithubWorkerDeps,
): Promise<'CREATED' | 'UPDATED' | 'SUPERSEDED' | 'SKIPPED'> {
  const { db } = deps;
  const scan = (
    await db.query<CommentScanRow>(
      `SELECT s.user_id, s.status, s.score, s.critical_count, s.high_count, s.medium_count, s.low_count, s.ai_enabled,
              g.installation_id, g.repo_id, g.repo_full_name, g.pr_number, g.head_sha, g.changed_files, g.truncated,
              (SELECT COUNT(*)::int FROM scan_files f WHERE f.scan_id = s.id AND f.status <> 'SKIPPED') AS analyzed_files
         FROM scans s JOIN github_pull_scans g ON g.scan_id = s.id
        WHERE s.id = $1`,
      [scanId],
    )
  ).rows[0];
  // 사용자가 스캔을 지웠거나 아직 끝나지 않은 스캔
  if (!scan || (scan.status !== 'COMPLETED' && scan.status !== 'FAILED')) return 'SKIPPED';
  // 그사이 연결을 끊었거나 다른 사용자에게 옮긴 설치에는 코멘트하지 않는다.
  const linked = await db.query(
    'SELECT 1 FROM github_installations WHERE installation_id = $1 AND user_id = $2 AND suspended_at IS NULL',
    [scan.installation_id, scan.user_id],
  );
  if (!linked.rowCount) return 'SKIPPED';

  const top = await db.query<{ rule_code: string; severity: string; start_line: number; path: string }>(
    `SELECT v.rule_code, v.severity, v.start_line, f.path
       FROM vulnerabilities v JOIN scan_files f ON f.id = v.scan_file_id
      WHERE v.scan_id = $1 AND v.ai_verdict <> 'REJECTED' AND v.status = 'OPEN'
      ORDER BY CASE v.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END,
               f.path, v.start_line, v.id
      LIMIT ${TOP_FINDINGS}`,
    [scanId],
  );
  const findings: CommentFinding[] = top.rows.map((r) => ({
    ruleCode: r.rule_code,
    severity: r.severity,
    path: r.path,
    line: r.start_line,
  }));
  const body = renderScanComment({
    status: scan.status as 'COMPLETED' | 'FAILED',
    score: scan.score,
    counts: {
      critical: scan.critical_count,
      high: scan.high_count,
      medium: scan.medium_count,
      low: scan.low_count,
    },
    headSha: scan.head_sha,
    analyzedFiles: scan.analyzed_files,
    changedFiles: scan.changed_files,
    truncated: scan.truncated,
    maxFiles: deps.uploadMaxFiles,
    top: findings,
    resultUrl: `${deps.publicUrl}/scans/${scanId}`,
    aiEnabled: scan.ai_enabled && deps.aiAvailable,
  });
  return upsertPrComment(
    deps,
    {
      installationId: scan.installation_id,
      repoId: scan.repo_id,
      repo: repoRef(scan.repo_full_name),
      number: scan.pr_number,
      headSha: scan.head_sha,
    },
    body,
  );
}

/** 스캔이 끝났을 때(완료·최종 실패) PR 스캔이면 코멘트 작업을 큐에 넣는다. */
export async function enqueueCommentIfGithub(
  db: Db,
  queue: Pick<ScanQueue, 'enqueueGithubComment'>,
  scanId: number,
): Promise<void> {
  const { rowCount } = await db.query('SELECT 1 FROM github_pull_scans WHERE scan_id = $1', [scanId]);
  if (rowCount) await queue.enqueueGithubComment(scanId);
}
