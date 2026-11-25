import { createPrivateKey, type KeyObject } from 'node:crypto';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { z } from 'zod';

/** 비어 있으면 없는 값으로 본다 (docker compose 가 설정 안 된 변수를 빈 문자열로 넘긴다) */
const optionalString = z
  .string()
  .optional()
  .transform((v) => (v?.trim() ? v.trim() : undefined));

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
  /** 사용자가 보는 VibeSec 주소 (PR 코멘트의 결과 화면 링크). 운영은 docker-compose 가 https://DOMAIN 으로 넣는다 */
  PUBLIC_URL: z.url({ message: 'PUBLIC_URL 은 http(s) 주소여야 합니다' }).default('http://localhost:3000'),
  // ── GitHub App (넷 다 비우면 GitHub 연동을 끈다) ──
  GITHUB_APP_ID: optionalString,
  GITHUB_APP_SLUG: optionalString,
  GITHUB_APP_PRIVATE_KEY_BASE64: optionalString,
  GITHUB_WEBHOOK_SECRET: optionalString,
  GITHUB_API_URL: z.url().default('https://api.github.com'),
  GITHUB_URL: z.url().default('https://github.com'),
  /** 사용자 한 명이 한 시간에 받을 수 있는 PR 스캔 수 (공개 저장소의 PR 남발로 AI 비용이 새지 않게) */
  GITHUB_SCANS_PER_HOUR: z.coerce.number().int().min(1).default(30),
});

export interface GithubAppConfig {
  appId: string;
  /** App 의 URL 이름 (github.com/apps/<slug>) — 설치 링크와 봇 계정 이름(<slug>[bot])에 쓴다 */
  slug: string;
  privateKey: KeyObject;
  webhookSecret: string;
  apiUrl: string;
  webUrl: string;
  scansPerHour: number;
}

/**
 * App private key: base64 한 줄(권장, .env 에 여러 줄을 넣기 어려워서) 또는 \n 으로 이은 PEM.
 * 오류 메시지에는 값을 넣지 않는다.
 */
export function parseGithubPrivateKey(value: string): KeyObject {
  const pem = value.includes('-----BEGIN')
    ? value.replace(/\\n/g, '\n')
    : Buffer.from(value, 'base64').toString('utf8');
  let key: KeyObject;
  try {
    key = createPrivateKey(pem);
  } catch {
    throw new Error(
      'GITHUB_APP_PRIVATE_KEY_BASE64 를 읽을 수 없습니다. App 의 private key(.pem) 파일을 base64 한 줄로 넣으세요 (docs/GITHUB_APP.md)',
    );
  }
  if (key.asymmetricKeyType !== 'rsa')
    throw new Error('GITHUB_APP_PRIVATE_KEY_BASE64 는 GitHub App 의 RSA 키여야 합니다');
  return key;
}

function parseGithubConfig(e: z.infer<typeof EnvSchema>): GithubAppConfig | null {
  const required = {
    GITHUB_APP_ID: e.GITHUB_APP_ID,
    GITHUB_APP_SLUG: e.GITHUB_APP_SLUG,
    GITHUB_APP_PRIVATE_KEY_BASE64: e.GITHUB_APP_PRIVATE_KEY_BASE64,
    GITHUB_WEBHOOK_SECRET: e.GITHUB_WEBHOOK_SECRET,
  };
  const missing = Object.entries(required)
    .filter(([, value]) => !value)
    .map(([name]) => name);
  if (missing.length === Object.keys(required).length) return null;
  if (missing.length > 0) throw new Error(`GitHub App 설정이 일부만 있습니다. 빠진 값: ${missing.join(', ')}`);
  const appId = e.GITHUB_APP_ID as string;
  const slug = e.GITHUB_APP_SLUG as string;
  const webhookSecret = e.GITHUB_WEBHOOK_SECRET as string;
  if (!/^\d+$/.test(appId)) throw new Error('GITHUB_APP_ID 는 숫자여야 합니다 (App 설정 화면의 App ID)');
  if (!/^[a-z0-9][a-z0-9-]{0,99}$/i.test(slug)) {
    throw new Error('GITHUB_APP_SLUG 는 App 주소(github.com/apps/<slug>)의 영문·숫자·- 부분이어야 합니다');
  }
  if (webhookSecret.length < 20) {
    throw new Error('GITHUB_WEBHOOK_SECRET 은 20자 이상이어야 합니다 (예: openssl rand -hex 32)');
  }
  return {
    appId,
    slug,
    privateKey: parseGithubPrivateKey(e.GITHUB_APP_PRIVATE_KEY_BASE64 as string),
    webhookSecret,
    apiUrl: e.GITHUB_API_URL.replace(/\/+$/, ''),
    webUrl: e.GITHUB_URL.replace(/\/+$/, ''),
    scansPerHour: e.GITHUB_SCANS_PER_HOUR,
  };
}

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
  /** 사용자가 보는 VibeSec 주소 (끝의 / 제외) */
  publicUrl: string;
  /** GitHub App 연동. 설정하지 않으면 null (Webhook·연결 API 가 404) */
  github: GithubAppConfig | null;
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
    publicUrl: e.PUBLIC_URL.replace(/\/+$/, ''),
    github: parseGithubConfig(e),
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
