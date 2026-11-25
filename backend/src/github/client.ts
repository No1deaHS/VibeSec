/**
 * GitHub REST API 클라이언트 (GitHub App 인증).
 * - App JWT(RS256, 9분)로 설치 조회·설치 토큰 발급
 * - 설치 토큰(1시간)은 저장소·권한을 최소로 좁혀 발급하고 만료 5분 전까지 메모리에 재사용
 * 토큰·JWT 는 Authorization 헤더에만 싣고, 오류 메시지·로그에는 넣지 않는다.
 */
import type { KeyObject } from 'node:crypto';
import { SignJWT } from 'jose';

export const GITHUB_API_VERSION = '2026-03-10';
const USER_AGENT = 'VibeSec';
const TIMEOUT_MS = 15_000;
/** 설치 토큰 권한: PR 코멘트(쓰기)·파일 내용(읽기)·메타데이터(읽기)만 */
const TOKEN_PERMISSIONS = { contents: 'read', pull_requests: 'write', metadata: 'read' } as const;

export class GitHubApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'GitHubApiError';
  }
}

export interface InstallationInfo {
  id: number;
  account: { login: string; type: string };
  repositorySelection: 'all' | 'selected';
  createdAt: string | null;
  updatedAt: string | null;
  suspendedAt: string | null;
}

export interface RepositoryInfo {
  id: number;
  fullName: string;
  private: boolean;
  htmlUrl: string;
}

export interface PullFile {
  filename: string;
  status: string;
  sha: string | null;
}

export interface IssueComment {
  id: number;
  body: string;
  /** 코멘트를 단 App (우리 App 의 코멘트인지 확인) */
  appId: number | null;
  userLogin: string | null;
}

export interface RepoRef {
  owner: string;
  name: string;
}

export interface GitHubClientOptions {
  apiUrl: string;
  appId: string;
  privateKey: KeyObject;
}

interface RequestOptions {
  token: string;
  body?: unknown;
  accept?: string;
}

const seg = (value: string | number) => encodeURIComponent(String(value));
const repoPath = (repo: RepoRef) => `/repos/${seg(repo.owner)}/${seg(repo.name)}`;

export class GitHubClient {
  private appJwtCache: { jwt: string; expiresAt: number } | null = null;
  private readonly tokenCache = new Map<string, { token: string; expiresAt: number }>();

  constructor(private readonly options: GitHubClientOptions) {}

  get appId(): number {
    return Number(this.options.appId);
  }

  /** App JWT: iat 은 시계 오차를 감안해 60초 전, 만료는 9분 뒤 (최대 10분). 만료 1분 전까지 재사용한다. */
  async appJwt(): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    if (this.appJwtCache && this.appJwtCache.expiresAt > now + 60) return this.appJwtCache.jwt;
    const expiresAt = now + 9 * 60;
    const jwt = await new SignJWT({})
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
      .setIssuer(this.options.appId)
      .setIssuedAt(now - 60)
      .setExpirationTime(expiresAt)
      .sign(this.options.privateKey);
    this.appJwtCache = { jwt, expiresAt };
    return jwt;
  }

  private async request(method: string, path: string, options: RequestOptions): Promise<Response> {
    const headers: Record<string, string> = {
      accept: options.accept ?? 'application/vnd.github+json',
      authorization: `Bearer ${options.token}`,
      'user-agent': USER_AGENT,
      'x-github-api-version': GITHUB_API_VERSION,
    };
    if (options.body !== undefined) headers['content-type'] = 'application/json';
    const response = await fetch(`${this.options.apiUrl}${path}`, {
      method,
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (response.ok) return response;
    // 설치를 지웠다 다시 깔았거나 토큰이 폐기된 경우: 캐시한 토큰을 버려 다음 시도에서 새로 받게 한다.
    if (response.status === 401) {
      for (const [key, entry] of this.tokenCache) if (entry.token === options.token) this.tokenCache.delete(key);
      this.appJwtCache = null;
    }
    const detail = (await response.json().catch(() => null)) as { message?: string } | null;
    const message = typeof detail?.message === 'string' ? `: ${detail.message.slice(0, 200)}` : '';
    throw new GitHubApiError(
      response.status,
      `GitHub API ${method} ${path.split('?')[0]} → ${response.status}${message}`,
    );
  }

  private async json<T>(method: string, path: string, options: RequestOptions): Promise<T> {
    return (await (await this.request(method, path, options)).json()) as T;
  }

  /** 이 App 의 설치 정보. 없거나 다른 App 의 설치면 null */
  async getInstallation(installationId: number): Promise<InstallationInfo | null> {
    try {
      const raw = await this.json<{
        id: number;
        account: { login?: string; slug?: string; type?: string } | null;
        repository_selection: 'all' | 'selected';
        target_type?: string;
        created_at?: string | null;
        updated_at?: string | null;
        suspended_at?: string | null;
      }>('GET', `/app/installations/${seg(installationId)}`, { token: await this.appJwt() });
      return {
        id: raw.id,
        account: {
          login: raw.account?.login ?? raw.account?.slug ?? '',
          type: raw.account?.type ?? raw.target_type ?? 'User',
        },
        repositorySelection: raw.repository_selection,
        createdAt: raw.created_at ?? null,
        updatedAt: raw.updated_at ?? null,
        suspendedAt: raw.suspended_at ?? null,
      };
    } catch (error) {
      if (error instanceof GitHubApiError && error.status === 404) return null;
      throw error;
    }
  }

  /** 설치 토큰. repositoryIds 를 주면 그 저장소만 접근할 수 있는 토큰을 받는다. */
  async installationToken(installationId: number, repositoryIds?: number[]): Promise<string> {
    const key = `${installationId}:${repositoryIds?.join(',') ?? '*'}`;
    const cached = this.tokenCache.get(key);
    if (cached && cached.expiresAt > Date.now() + 5 * 60_000) return cached.token;
    const result = await this.json<{ token: string; expires_at: string }>(
      'POST',
      `/app/installations/${seg(installationId)}/access_tokens`,
      {
        token: await this.appJwt(),
        body: { permissions: TOKEN_PERMISSIONS, ...(repositoryIds ? { repository_ids: repositoryIds } : {}) },
      },
    );
    const expiresAt = Date.parse(result.expires_at);
    this.tokenCache.set(key, {
      token: result.token,
      expiresAt: Number.isFinite(expiresAt) ? expiresAt : Date.now() + 50 * 60_000,
    });
    return result.token;
  }

  /** 설치가 접근할 수 있는 저장소 (처음 limit 개와 전체 개수) */
  async listInstallationRepos(
    installationId: number,
    limit = 100,
  ): Promise<{ total: number; repos: RepositoryInfo[] }> {
    const token = await this.installationToken(installationId);
    const page = await this.json<{
      total_count: number;
      repositories: Array<{ id: number; full_name: string; private: boolean; html_url: string }>;
    }>('GET', `/installation/repositories?per_page=${Math.min(limit, 100)}`, { token });
    return {
      total: page.total_count,
      repos: page.repositories.map((r) => ({
        id: r.id,
        fullName: r.full_name,
        private: r.private,
        htmlUrl: r.html_url,
      })),
    };
  }

  /**
   * PR 의 변경 파일. 삭제된 파일은 빼고 최대 max 개까지 모은다.
   * truncated: max 를 넘는 변경 파일이 더 있었는지
   */
  async listPullFiles(
    token: string,
    repo: RepoRef,
    number: number,
    max: number,
  ): Promise<{ files: PullFile[]; truncated: boolean }> {
    const files: PullFile[] = [];
    // GitHub 는 PR 당 최대 3000개(100개씩 30쪽)까지 돌려준다.
    for (let page = 1; page <= 30; page++) {
      const batch = await this.json<Array<{ filename: string; status: string; sha: string | null }>>(
        'GET',
        `${repoPath(repo)}/pulls/${seg(number)}/files?per_page=100&page=${page}`,
        { token },
      );
      for (const file of batch) {
        if (file.status === 'removed') continue;
        if (files.length >= max) return { files, truncated: true };
        files.push({ filename: file.filename, status: file.status, sha: file.sha });
      }
      if (batch.length < 100) break;
    }
    return { files, truncated: false };
  }

  /** 파일 원본(blob). maxBytes 를 넘으면 받다가 멈추고 null */
  async getBlob(token: string, repo: RepoRef, sha: string, maxBytes: number): Promise<Buffer | null> {
    const response = await this.request('GET', `${repoPath(repo)}/git/blobs/${seg(sha)}`, {
      token,
      accept: 'application/vnd.github.raw+json',
    });
    const declared = Number(response.headers.get('content-length') ?? Number.NaN);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => undefined);
      return null;
    }
    if (!response.body) return Buffer.alloc(0);
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of response.body) {
      size += chunk.byteLength;
      if (size > maxBytes) {
        await response.body.cancel().catch(() => undefined);
        return null;
      }
      chunks.push(Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  }

  /** PR(이슈) 코멘트 목록. 오래된 순으로 최대 1000개 */
  async listIssueComments(token: string, repo: RepoRef, number: number): Promise<IssueComment[]> {
    const comments: IssueComment[] = [];
    for (let page = 1; page <= 10; page++) {
      const batch = await this.json<
        Array<{
          id: number;
          body?: string | null;
          user?: { login?: string } | null;
          performed_via_github_app?: { id?: number } | null;
        }>
      >('GET', `${repoPath(repo)}/issues/${seg(number)}/comments?per_page=100&page=${page}`, { token });
      for (const c of batch) {
        comments.push({
          id: c.id,
          body: c.body ?? '',
          appId: c.performed_via_github_app?.id ?? null,
          userLogin: c.user?.login ?? null,
        });
      }
      if (batch.length < 100) break;
    }
    return comments;
  }

  async createIssueComment(token: string, repo: RepoRef, number: number, body: string): Promise<number> {
    const created = await this.json<{ id: number }>('POST', `${repoPath(repo)}/issues/${seg(number)}/comments`, {
      token,
      body: { body },
    });
    return created.id;
  }

  /** 코멘트 수정. 이미 지워진 코멘트면 false */
  async updateIssueComment(token: string, repo: RepoRef, commentId: number, body: string): Promise<boolean> {
    try {
      await this.request('PATCH', `${repoPath(repo)}/issues/comments/${seg(commentId)}`, { token, body: { body } });
      return true;
    } catch (error) {
      if (error instanceof GitHubApiError && error.status === 404) return false;
      throw error;
    }
  }
}
