import { type Job, Worker } from 'bullmq';
import type { Db } from '../db/pool.js';
import { markScanFailed, markScanRetrying, type ProcessDeps, processScan, scanExists } from './process-scan.js';
import { createRedis, type ScanJobData } from './queue.js';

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
  logger?: Logger;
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
    return outcome;
  } catch (error) {
    if (!(await scanExists(db, scanId))) return 'SKIPPED'; // 처리 중 사용자가 삭제
    const kind = error instanceof Error ? error.name : 'Error';
    const finalAttempt = job.attemptsMade + 1 >= (job.opts.attempts ?? 1);
    logger?.error({ scanId, err: error, attempt: job.attemptsMade + 1 }, '스캔 처리 실패');
    if (finalAttempt) await markScanFailed(db, scanId, `분석 중 오류가 발생했습니다 (${kind})`);
    else await markScanRetrying(db, scanId, kind);
    throw error;
  }
}

export interface ScanWorkerHandle {
  worker: Worker<ScanJobData>;
  close(): Promise<void>;
}

export function createScanWorker(options: ScanWorkerOptions): ScanWorkerHandle {
  const { deps, logger } = options;
  const connection = createRedis(options.redisUrl, true);
  const worker = new Worker<ScanJobData>(options.queueName, (job) => handleScanJob(job, deps.db, deps, logger), {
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
