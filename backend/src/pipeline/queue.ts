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

export type JobData = ScanJobData | SuggestionJobData;

export interface ScanQueue {
  enqueue(scanId: number): Promise<void>;
  enqueueSuggestion(suggestionId: number): Promise<void>;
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
    async close() {
      await queue.close();
      await connection.quit();
    },
  };
}
