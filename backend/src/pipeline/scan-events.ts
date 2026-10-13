/**
 * 스캔 진행 알림 (SSE 용).
 * 워커가 단계가 바뀔 때마다 pg_notify 로 알리고, API 서버는 전용 연결 하나로 LISTEN 해
 * 그 스캔을 구독 중인 SSE 연결에 전달한다. Redis Pub/Sub 같은 새 인프라 없이 기존 PostgreSQL 만 쓴다.
 * 알림은 보조 수단이다: 연결이 끊겨 알림을 놓쳐도 SSE 라우트가 주기적으로 다시 조회한다.
 */
import type { Db, DbClient, Queryable } from '../db/pool.js';

export const SCAN_EVENTS_CHANNEL = 'scan_events';

export interface ScanProgress {
  scanId: number;
  /** AI 검증 진행: 끝난 수 / 전체 */
  done?: number;
  total?: number;
}

/** 알림 실패는 스캔 처리를 멈추지 않는다. */
export async function notifyScan(db: Queryable, progress: ScanProgress): Promise<void> {
  await db.query('SELECT pg_notify($1, $2)', [SCAN_EVENTS_CHANNEL, JSON.stringify(progress)]).catch(() => undefined);
}

type Listener = (progress: ScanProgress) => void;
type Logger = { warn: (obj: object, msg?: string) => void };

export class ScanEventHub {
  private client: DbClient | null = null;
  private starting: Promise<void> | null = null;
  private readonly listeners = new Map<number, Set<Listener>>();
  private closed = false;

  constructor(
    private readonly db: Db,
    private readonly logger?: Logger,
  ) {}

  /** 구독을 시작한다 (첫 구독 때 LISTEN 연결을 연다). 반환한 함수로 구독을 끝낸다. */
  subscribe(scanId: number, listener: Listener): () => void {
    void this.ensureStarted();
    let set = this.listeners.get(scanId);
    if (!set) {
      set = new Set();
      this.listeners.set(scanId, set);
    }
    set.add(listener);
    return () => {
      set.delete(listener);
      if (set.size === 0) this.listeners.delete(scanId);
    };
  }

  /** 테스트·준비 확인용: LISTEN 연결이 열릴 때까지 기다린다. */
  ready(): Promise<void> {
    return this.ensureStarted();
  }

  private ensureStarted(): Promise<void> {
    if (this.client || this.closed) return Promise.resolve();
    this.starting ??= this.start().finally(() => {
      this.starting = null;
    });
    return this.starting;
  }

  private async start(): Promise<void> {
    try {
      const client = await this.db.connect();
      client.on('notification', (message) => this.dispatch(message.payload));
      client.on('error', (err) => {
        // 끊기면 다음 구독 때 다시 연결한다. 그 사이는 SSE 라우트의 주기적 재조회가 메운다.
        this.logger?.warn({ err }, '스캔 이벤트 연결이 끊겼습니다');
        if (this.client === client) this.client = null;
        client.release(err);
      });
      await client.query(`LISTEN ${SCAN_EVENTS_CHANNEL}`);
      if (this.closed) {
        client.release();
        return;
      }
      this.client = client;
    } catch (err) {
      this.logger?.warn({ err }, '스캔 이벤트 LISTEN 실패 (SSE 는 주기적 재조회로 동작)');
    }
  }

  private dispatch(payload: string | undefined): void {
    let progress: ScanProgress;
    try {
      progress = JSON.parse(payload ?? '') as ScanProgress;
    } catch {
      return;
    }
    if (!Number.isInteger(progress.scanId)) return;
    for (const listener of this.listeners.get(progress.scanId) ?? []) listener(progress);
  }

  async close(): Promise<void> {
    this.closed = true;
    await this.starting;
    const client = this.client;
    this.client = null;
    this.listeners.clear();
    if (client) {
      await client.query(`UNLISTEN ${SCAN_EVENTS_CHANNEL}`).catch(() => undefined);
      client.release();
    }
  }
}
