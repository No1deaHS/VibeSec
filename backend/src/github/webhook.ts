/**
 * GitHub Webhook: 서명 검증과 처리할 이벤트 고르기.
 * 저장·큐에는 워커가 쓰는 필드만 담는다 (PR 본문·사용자 정보 등 원문 전체를 남기지 않음).
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';

/**
 * X-Hub-Signature-256: "sha256=" + HMAC-SHA256(secret, 받은 바이트 그대로) 의 16진수.
 * 길이가 같은 바이트끼리 상수 시간 비교한다 (형식이 틀리면 길이가 달라 바로 거짓).
 */
export function verifySignature(secret: string, body: Buffer, header: string | undefined): boolean {
  if (typeof header !== 'string' || !header.startsWith('sha256=')) return false;
  const received = Buffer.from(header.slice('sha256='.length), 'hex');
  const expected = createHmac('sha256', secret).update(body).digest();
  return received.length === expected.length && timingSafeEqual(received, expected);
}

/** 스캔하는 PR 동작: 열림, 커밋 추가(synchronize), 다시 열림 */
export const PULL_REQUEST_ACTIONS = new Set(['opened', 'synchronize', 'reopened']);
/** 설치 정리용: 생성(기록만), 삭제(연결 해제), 일시 중지·해제 */
export const INSTALLATION_ACTIONS = new Set(['created', 'deleted', 'suspend', 'unsuspend']);

export interface PullRequestEventData {
  repo: { id: number; owner: string; name: string; fullName: string };
  number: number;
  headSha: string;
  prUrl: string;
  /** 포크에서 온 PR (코드를 실행하지 않고 정적 분석만 하므로 그대로 처리) */
  fromFork: boolean;
}

export interface InstallationEventData {
  account: string | null;
}

export type ParsedWebhook =
  | { event: 'pull_request'; action: string; installationId: number; data: PullRequestEventData }
  | { event: 'installation'; action: string; installationId: number; data: InstallationEventData };

const PullRequestPayload = z.object({
  action: z.string(),
  installation: z.object({ id: z.number().int().positive() }),
  repository: z.object({
    id: z.number().int().positive(),
    name: z.string().min(1).max(100),
    full_name: z.string().min(3).max(200),
    owner: z.object({ login: z.string().min(1).max(100) }),
  }),
  pull_request: z.object({
    number: z.number().int().positive(),
    html_url: z.url(),
    head: z.object({
      sha: z.string().regex(/^[0-9a-f]{40}([0-9a-f]{24})?$/),
      repo: z.object({ full_name: z.string() }).nullable(),
    }),
  }),
});

const InstallationPayload = z.object({
  action: z.string(),
  installation: z.object({
    id: z.number().int().positive(),
    account: z.object({ login: z.string().optional(), slug: z.string().optional() }).nullable().optional(),
  }),
});

export class InvalidWebhookError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidWebhookError';
  }
}

/** 처리할 이벤트면 필요한 필드만 뽑아 돌려주고, 아니면 null. 처리할 이벤트인데 형식이 틀리면 InvalidWebhookError */
export function parseWebhook(event: string, payload: unknown): ParsedWebhook | null {
  const action = (payload as { action?: unknown } | null)?.action;
  if (typeof action !== 'string') return null;

  if (event === 'pull_request' && PULL_REQUEST_ACTIONS.has(action)) {
    const parsed = PullRequestPayload.safeParse(payload);
    if (!parsed.success) throw new InvalidWebhookError('pull_request 이벤트 형식이 올바르지 않습니다');
    const { installation, repository, pull_request: pr } = parsed.data;
    return {
      event: 'pull_request',
      action,
      installationId: installation.id,
      data: {
        repo: {
          id: repository.id,
          owner: repository.owner.login,
          name: repository.name,
          fullName: repository.full_name,
        },
        number: pr.number,
        headSha: pr.head.sha,
        prUrl: pr.html_url,
        fromFork: pr.head.repo !== null && pr.head.repo.full_name !== repository.full_name,
      },
    };
  }

  if (event === 'installation' && INSTALLATION_ACTIONS.has(action)) {
    const parsed = InstallationPayload.safeParse(payload);
    if (!parsed.success) throw new InvalidWebhookError('installation 이벤트 형식이 올바르지 않습니다');
    const account = parsed.data.installation.account;
    return {
      event: 'installation',
      action,
      installationId: parsed.data.installation.id,
      data: { account: account?.login ?? account?.slug ?? null },
    };
  }
  return null;
}
