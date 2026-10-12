import { buildApp } from './app.js';
import { loadConfig, loadDotEnv } from './config.js';
import { migrate } from './db/migrate.js';
import { createPool } from './db/pool.js';
import { createScanQueue } from './pipeline/queue.js';

loadDotEnv();
const config = loadConfig();
const db = createPool(config.databaseUrl);
await migrate(db);
const queue = createScanQueue(config.redisUrl, config.queueName);
const app = await buildApp({
  config,
  db,
  queue,
  logger: { level: config.nodeEnv === 'production' ? 'info' : 'debug' },
});

const shutdown = async (signal: string) => {
  app.log.info({ signal }, '종료 중');
  await app.close();
  await queue.close();
  await db.end();
  process.exit(0);
};
process.once('SIGINT', () => void shutdown('SIGINT'));
process.once('SIGTERM', () => void shutdown('SIGTERM'));

await app.listen({ port: config.port, host: config.host });
