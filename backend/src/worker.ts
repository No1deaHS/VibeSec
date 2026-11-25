import pino from 'pino';
import { loadConfig, loadDotEnv } from './config.js';
import { migrate } from './db/migrate.js';
import { createPool } from './db/pool.js';
import { GitHubClient } from './github/client.js';
import { enqueueCommentIfGithub, type GithubWorkerDeps } from './github/pr-scan.js';
import { AiVerifier } from './pipeline/ai-verifier.js';
import { ClaudeModelClient } from './pipeline/claude-client.js';
import { DependencyChecker, NpmRegistryClient, OsvClient } from './pipeline/dependencies.js';
import { runMaintenance } from './pipeline/maintenance.js';
import { createScanQueue } from './pipeline/queue.js';
import { createScanWorker } from './pipeline/scan-worker.js';

loadDotEnv();
const config = loadConfig();
const logger = pino({ name: 'vibesec-worker', level: config.nodeEnv === 'production' ? 'info' : 'debug' });
const db = createPool(config.databaseUrl);
await migrate(db);

const verifier = config.anthropicApiKey
  ? new AiVerifier(new ClaudeModelClient(config.anthropicApiKey, config.aiModel, config.aiTimeoutMs), logger)
  : null;
if (!verifier) logger.warn('ANTHROPIC_API_KEY 가 없어 AI 검증 없이 AST 결과만 저장합니다 (ai_verdict=UNVERIFIED)');

// 의존성 점검: 패키지 이름·버전만 OSV.dev·npm 레지스트리에 조회한다 (조회 실패는 건너뜀).
const dependencyChecker = config.dependencyCheck
  ? new DependencyChecker(new OsvClient(), new NpmRegistryClient(), logger)
  : null;

// 큐: 정리 작업의 재등록과 PR 스캔(스캔·코멘트 작업 등록)에 쓴다.
const queue = createScanQueue(config.redisUrl, config.queueName);

// GitHub App: PR 의 바뀐 파일을 내려받아 스캔하고 결과를 PR 코멘트로 남긴다.
const github: GithubWorkerDeps | null = config.github
  ? {
      db,
      client: new GitHubClient({
        apiUrl: config.github.apiUrl,
        appId: config.github.appId,
        privateKey: config.github.privateKey,
      }),
      queue,
      publicUrl: config.publicUrl,
      slug: config.github.slug,
      uploadMaxFiles: config.uploadMaxFiles,
      uploadMaxBytes: config.uploadMaxBytes,
      scansPerHour: config.github.scansPerHour,
      aiAvailable: Boolean(verifier),
      logger,
    }
  : null;

const worker = createScanWorker({
  redisUrl: config.redisUrl,
  queueName: config.queueName,
  concurrency: config.workerConcurrency,
  deps: {
    db,
    verifier,
    maxAiCalls: config.aiMaxCallsPerScan,
    dependencyChecker,
    onScanFinished: github ? (scanId) => enqueueCommentIfGithub(db, queue, scanId) : undefined,
  },
  github,
  logger,
});
worker.worker.on('error', (error) => logger.error({ err: error }, '워커 오류'));

// 큐 재등록·원문 보관 기간 정리
const maintenance = setInterval(() => {
  runMaintenance(db, queue, config.sourceRetentionDays)
    .then((result) => {
      if (result.requeued || result.purged) logger.info(result, '정리 작업');
    })
    .catch((error) => logger.error({ err: error }, '정리 작업 실패'));
}, 60_000);

logger.info(
  {
    queue: config.queueName,
    concurrency: config.workerConcurrency,
    ai: Boolean(verifier),
    dependencyCheck: Boolean(dependencyChecker),
    github: Boolean(github),
  },
  '스캔 워커 시작',
);

const shutdown = async (signal: string) => {
  logger.info({ signal }, '종료 중');
  clearInterval(maintenance);
  await worker.close();
  await queue.close();
  await db.end();
  process.exit(0);
};
process.once('SIGINT', () => void shutdown('SIGINT'));
process.once('SIGTERM', () => void shutdown('SIGTERM'));
