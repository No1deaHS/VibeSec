import { Queue } from 'bullmq';
import { Redis } from 'ioredis';

export const SCAN_JOB_NAME = 'scan';

/** 실패 시 최대 3회 재시도 (총 4회 시도), 지수 백오프 */
export const SCAN_JOB_ATTEMPTS = 4;

/** 추천 재생성 작업 (같은 큐·워커가 처리) */
export const SUGGESTION_JOB_NAME = 'suggestion';

export interface ScanJobData {
  scanId: number;
}

export interface SuggestionJobData {
  suggestionId: number;
}

/** GitHub Webhook 처리 (PR 파일 내려받기 → 스캔 생성, 설치 정리) */
export const GITHUB_EVENT_JOB_NAME = 'github-event';
/** 끝난 PR 스캔의 결과를 PR 코멘트로 작성·갱신 */
export const GITHUB_COMMENT_JOB_NAME = 'github-comment';

export interface GithubEventJobData {
  deliveryId: string;
}

export interface GithubCommentJobData {
  scanId: number;
}

export type JobData = ScanJobData | SuggestionJobData | GithubEventJobData | GithubCommentJobData;

export interface ScanQueue {
  enqueue(scanId: number): Promise<void>;
  enqueueSuggestion(suggestionId: number): Promise<void>;
  /** run: 같은 전달을 다시 처리할 때(실패 후 재전송) 작업 ID 를 새로 만들기 위한 회차 */
  enqueueGithubEvent(deliveryId: string, run: number): Promise<void>;
  /** key: 같은 스캔의 코멘트를 다른 계기로 다시 갱신할 때 작업 ID 를 구분 */
  enqueueGithubComment(scanId: number, key?: string): Promise<void>;
  close(): Promise<void>;
}

/**
 * BullMQ 6 은 ESM 에서 연결 옵션 대신 만들어 둔 Redis 클라이언트를 받는다.
 * 넘겨준 클라이언트는 BullMQ 가 닫지 않으므로 호출한 쪽에서 quit() 해야 한다.
 * 워커용은 연결이 끊겨도 명령을 무한 재시도해야 한다 (maxRetriesPerRequest: null, BullMQ 권장).
 */
export function createRedis(url: string, forWorker = false): Redis {
  return new Redis(url, forWorker ? { maxRetriesPerRequest: null } : {});
}

export function createScanQueue(redisUrl: string, name: string, prefix?: string): ScanQueue {
  const connection = createRedis(redisUrl);
  const queue = new Queue<JobData>(name, {
    connection,
    prefix,
    defaultJobOptions: {
      attempts: SCAN_JOB_ATTEMPTS,
      backoff: { type: 'exponential', delay: 3_000 },
      removeOnComplete: 1_000,
      removeOnFail: 5_000,
    },
  });
  return {
    async enqueue(scanId) {
      // jobId 로 같은 스캔이 큐에 두 번 들어가지 않게 한다.
      await queue.add(SCAN_JOB_NAME, { scanId }, { jobId: `scan-${scanId}` });
    },
    async enqueueSuggestion(suggestionId) {
      // AI 호출은 비용이 들므로 실패해도 한 번만 재시도한다.
      await queue.add(
        SUGGESTION_JOB_NAME,
        { suggestionId },
        { jobId: `suggestion-${suggestionId}`, attempts: 2, backoff: { type: 'fixed', delay: 5_000 } },
      );
    },
    async enqueueGithubEvent(deliveryId, run) {
      await queue.add(GITHUB_EVENT_JOB_NAME, { deliveryId }, { jobId: `github-event-${deliveryId}-${run}` });
    },
    async enqueueGithubComment(scanId, key = 'done') {
      await queue.add(GITHUB_COMMENT_JOB_NAME, { scanId }, { jobId: `github-comment-${scanId}-${key}` });
    },
    async close() {
      await queue.close();
      await connection.quit();
    },
  };
}
