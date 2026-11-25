import { type Job, Worker } from 'bullmq';
import type { Db } from '../db/pool.js';
import { GitHubApiError } from '../github/client.js';
import { type GithubWorkerDeps, handleGithubEvent, markEventFailed, publishScanComment } from '../github/pr-scan.js';
import { markScanFailed, markScanRetrying, type ProcessDeps, processScan, scanExists } from './process-scan.js';
import {
  createRedis,
  GITHUB_COMMENT_JOB_NAME,
  GITHUB_EVENT_JOB_NAME,
  type GithubCommentJobData,
  type GithubEventJobData,
  type JobData,
  type ScanJobData,
  SUGGESTION_JOB_NAME,
  type SuggestionJobData,
} from './queue.js';
import { markSuggestionFailed, regenerateSuggestion } from './regenerate.js';

type Logger = {
  info: (obj: object, msg?: string) => void;
  error: (obj: object, msg?: string) => void;
};

export interface ScanWorkerOptions {
  redisUrl: string;
  queueName: string;
  prefix?: string;
  concurrency: number;
  deps: ProcessDeps;
  /** GitHub App 연동 (설정하지 않으면 GitHub 작업은 기록만 정리하고 건너뛴다) */
  github?: GithubWorkerDeps | null;
  logger?: Logger;
}

const isFinalAttempt = (job: Job) => job.attemptsMade + 1 >= (job.opts.attempts ?? 1);

/** 사용자에게 보여 줄 오류 종류 (내부 상세·외부 응답 원문은 빼고) */
const errorKind = (error: unknown) =>
  error instanceof GitHubApiError ? `GitHub API ${error.status}` : error instanceof Error ? error.name : 'Error';

/** 스캔이 끝났을 때(완료·최종 실패) 후속 작업. 실패해도 스캔 결과에는 영향을 주지 않는다. */
async function notifyFinished(deps: ProcessDeps, scanId: number, logger?: Logger): Promise<void> {
  try {
    await deps.onScanFinished?.(scanId);
  } catch (error) {
    logger?.error({ scanId, err: error }, '스캔 완료 후속 작업 실패');
  }
}

/**
 * BullMQ 작업 처리기.
 * 실패하면 남은 시도가 있을 때 QUEUED(재시도 대기)로, 마지막 시도면 FAILED 로 기록한 뒤 예외를 다시 던져
 * BullMQ 가 지수 백오프로 재시도하게 한다. 사용자에게는 내부 오류 상세 대신 오류 종류만 보여 준다.
 */
export async function handleScanJob(job: Job<ScanJobData>, db: Db, deps: ProcessDeps, logger?: Logger) {
  const { scanId } = job.data;
  try {
    const outcome = await processScan(scanId, deps);
    logger?.info({ scanId, outcome }, '스캔 처리 완료');
    if (outcome === 'COMPLETED') await notifyFinished(deps, scanId, logger);
    return outcome;
  } catch (error) {
    if (!(await scanExists(db, scanId))) return 'SKIPPED'; // 처리 중 사용자가 삭제
    const kind = error instanceof Error ? error.name : 'Error';
    const finalAttempt = isFinalAttempt(job);
    logger?.error({ scanId, err: error, attempt: job.attemptsMade + 1 }, '스캔 처리 실패');
    if (finalAttempt) {
      await markScanFailed(db, scanId, `분석 중 오류가 발생했습니다 (${kind})`);
      await notifyFinished(deps, scanId, logger);
    } else await markScanRetrying(db, scanId, kind);
    throw error;
  }
}

/** GitHub Webhook 처리: 마지막 시도까지 실패하면 FAILED 로 기록한다 (GitHub 에서 재전송하면 다시 처리). */
export async function handleGithubEventJob(
  job: Job<GithubEventJobData>,
  github: GithubWorkerDeps | null | undefined,
  db: Db,
  logger?: Logger,
) {
  const { deliveryId } = job.data;
  if (!github) {
    await db.query(
      `UPDATE webhook_events SET status = 'IGNORED', note = '워커에 GitHub App 설정이 없음', processed_at = now()
        WHERE delivery_id = $1 AND status = 'QUEUED'`,
      [deliveryId],
    );
    return 'SKIPPED';
  }
  try {
    return await handleGithubEvent(deliveryId, github);
  } catch (error) {
    logger?.error({ deliveryId, err: error, attempt: job.attemptsMade + 1 }, 'GitHub 이벤트 처리 실패');
    if (isFinalAttempt(job)) await markEventFailed(db, deliveryId, `처리 실패 (${errorKind(error)})`);
    throw error;
  }
}

/** PR 코멘트 작성·갱신 (GitHub API 일시 오류는 BullMQ 가 재시도) */
export async function handleGithubCommentJob(
  job: Job<GithubCommentJobData>,
  github: GithubWorkerDeps | null | undefined,
  logger?: Logger,
) {
  const { scanId } = job.data;
  if (!github) return 'SKIPPED';
  try {
    const outcome = await publishScanComment(scanId, github);
    logger?.info({ scanId, outcome }, 'PR 코멘트 처리');
    return outcome;
  } catch (error) {
    logger?.error({ scanId, err: error, attempt: job.attemptsMade + 1, kind: errorKind(error) }, 'PR 코멘트 실패');
    throw error;
  }
}

/** 추천 재생성 작업: 마지막 시도까지 실패하면 FAILED 로 기록한다. */
export async function handleSuggestionJob(job: Job<SuggestionJobData>, deps: ProcessDeps, logger?: Logger) {
  const { suggestionId } = job.data;
  try {
    const outcome = await regenerateSuggestion(suggestionId, deps);
    logger?.info({ suggestionId, outcome }, '추천 재생성 완료');
    return outcome;
  } catch (error) {
    logger?.error({ suggestionId, err: error, attempt: job.attemptsMade + 1 }, '추천 재생성 실패');
    if (job.attemptsMade + 1 >= (job.opts.attempts ?? 1)) {
      await markSuggestionFailed(deps.db, suggestionId, 'AI 응답을 받지 못했습니다. 잠시 후 다시 요청하세요');
    }
    throw error;
  }
}

export interface ScanWorkerHandle {
  worker: Worker<JobData>;
  close(): Promise<void>;
}

export function createScanWorker(options: ScanWorkerOptions): ScanWorkerHandle {
  const { deps, logger } = options;
  const connection = createRedis(options.redisUrl, true);
  const process = (job: Job<JobData>) => {
    switch (job.name) {
      case SUGGESTION_JOB_NAME:
        return handleSuggestionJob(job as Job<SuggestionJobData>, deps, logger);
      case GITHUB_EVENT_JOB_NAME:
        return handleGithubEventJob(job as Job<GithubEventJobData>, options.github, deps.db, logger);
      case GITHUB_COMMENT_JOB_NAME:
        return handleGithubCommentJob(job as Job<GithubCommentJobData>, options.github, logger);
      default:
        return handleScanJob(job as Job<ScanJobData>, deps.db, deps, logger);
    }
  };
  const worker = new Worker<JobData>(options.queueName, process, {
    connection,
    prefix: options.prefix,
    concurrency: options.concurrency,
  });
  return {
    worker,
    async close() {
      await worker.close();
      await connection.quit();
    },
  };
}
