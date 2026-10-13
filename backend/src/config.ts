import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { z } from 'zod';

const EnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  HOST: z.string().min(1).default('127.0.0.1'),
  /**
   * 신뢰할 프록시: false | true | IP·CIDR·'loopback' 쉼표 목록.
   * 기본값 loopback: 같은 호스트의 Next.js 프록시가 붙여 주는 X-Forwarded-For 만 믿는다.
   */
  TRUST_PROXY: z.string().min(1).default('loopback'),
  DATABASE_URL: z.string().min(1),
  REDIS_URL: z.string().min(1),
  JWT_SECRET: z.string().min(32, 'JWT_SECRET 은 32자 이상이어야 합니다'),
  JWT_TTL: z
    .string()
    .regex(/^\d+[smhd]$/, 'JWT_TTL 형식 예: 15m, 2h')
    .default('15m'),
  /** Refresh Token 유효 기간 (쓸 때마다 새로 발급되어 기간이 다시 시작된다) */
  REFRESH_TTL_DAYS: z.coerce.number().int().min(1).max(90).default(14),
  ANTHROPIC_API_KEY: z
    .string()
    .optional()
    .transform((v) => (v ? v : undefined)),
  AI_MODEL: z.string().min(1).default('claude-opus-5-5'),
  AI_TIMEOUT_MS: z.coerce.number().int().positive().default(30_000),
  AI_MAX_CALLS_PER_SCAN: z.coerce.number().int().min(0).default(30),
  /** 의존성 점검(OSV.dev·npm 레지스트리 조회). 외부 통신이 막힌 환경이면 false */
  DEPENDENCY_CHECK: z.enum(['true', 'false']).default('true'),
  WORKER_CONCURRENCY: z.coerce.number().int().min(1).max(32).default(2),
  QUEUE_NAME: z.string().min(1).default('vibesec-scans'),
  UPLOAD_MAX_BYTES: z.coerce
    .number()
    .int()
    .positive()
    .default(5 * 1024 * 1024),
  UPLOAD_MAX_FILES: z.coerce.number().int().positive().default(300),
  SOURCE_RETENTION_DAYS: z.coerce.number().int().min(1).default(7),
  RATE_LIMIT_MAX: z.coerce.number().int().positive().default(300),
  AUTH_RATE_LIMIT_MAX: z.coerce.number().int().positive().default(10),
  SCAN_RATE_LIMIT_MAX: z.coerce.number().int().positive().default(20),
  MAX_ACTIVE_SCANS: z.coerce.number().int().positive().default(5),
});

function parseTrustProxy(value: string): boolean | string {
  const v = value.trim().toLowerCase();
  if (v === 'true') return true;
  if (v === 'false') return false;
  return value.trim();
}

export interface Config {
  nodeEnv: 'development' | 'test' | 'production';
  port: number;
  host: string;
  trustProxy: boolean | string;
  databaseUrl: string;
  redisUrl: string;
  jwtSecret: string;
  jwtTtl: string;
  refreshTtlDays: number;
  anthropicApiKey: string | undefined;
  aiModel: string;
  aiTimeoutMs: number;
  aiMaxCallsPerScan: number;
  dependencyCheck: boolean;
  workerConcurrency: number;
  queueName: string;
  uploadMaxBytes: number;
  uploadMaxFiles: number;
  sourceRetentionDays: number;
  /** 분당 요청 수: 전체(IP 당) / 로그인·가입(IP 당 + 이메일 당) / 스캔 요청(IP 당) */
  rateLimitMax: number;
  authRateLimitMax: number;
  scanRateLimitMax: number;
  /** 사용자당 동시에 대기·분석 중일 수 있는 스캔 수 */
  maxActiveScans: number;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = EnvSchema.safeParse(env);
  if (!parsed.success) {
    throw new Error(`환경 변수 설정 오류:\n${z.prettifyError(parsed.error)}`);
  }
  const e = parsed.data;
  return {
    nodeEnv: e.NODE_ENV,
    port: e.PORT,
    host: e.HOST,
    trustProxy: parseTrustProxy(e.TRUST_PROXY),
    databaseUrl: e.DATABASE_URL,
    redisUrl: e.REDIS_URL,
    jwtSecret: e.JWT_SECRET,
    jwtTtl: e.JWT_TTL,
    refreshTtlDays: e.REFRESH_TTL_DAYS,
    anthropicApiKey: e.ANTHROPIC_API_KEY,
    aiModel: e.AI_MODEL,
    aiTimeoutMs: e.AI_TIMEOUT_MS,
    aiMaxCallsPerScan: e.AI_MAX_CALLS_PER_SCAN,
    dependencyCheck: e.DEPENDENCY_CHECK === 'true',
    workerConcurrency: e.WORKER_CONCURRENCY,
    queueName: e.QUEUE_NAME,
    uploadMaxBytes: e.UPLOAD_MAX_BYTES,
    uploadMaxFiles: e.UPLOAD_MAX_FILES,
    sourceRetentionDays: e.SOURCE_RETENTION_DAYS,
    rateLimitMax: e.RATE_LIMIT_MAX,
    authRateLimitMax: e.AUTH_RATE_LIMIT_MAX,
    scanRateLimitMax: e.SCAN_RATE_LIMIT_MAX,
    maxActiveScans: e.MAX_ACTIVE_SCANS,
  };
}

/** 개발 환경에서 루트(.env) 또는 backend/.env 를 읽는다. 이미 설정된 값은 덮어쓰지 않는다. */
export function loadDotEnv(): void {
  if (process.env.NODE_ENV === 'production') return;
  for (const candidate of [resolve(process.cwd(), '.env'), resolve(process.cwd(), '..', '.env')]) {
    if (existsSync(candidate)) {
      process.loadEnvFile(candidate);
      return;
    }
  }
}
