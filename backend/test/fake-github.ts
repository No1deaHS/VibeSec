/**
 * 통합 테스트용 가짜 GitHub REST API.
 * 실제 GitHub 처럼 App JWT(RS256)를 공개 키로 검증하고, 설치 토큰이 그 저장소에 접근할 수 있는지 확인한다.
 * 쓰는 엔드포인트만 흉내 낸다: 설치 조회·토큰 발급·설치 저장소, PR 변경 파일, blob, 이슈 코멘트 목록·작성·수정.
 */
import { createHash, generateKeyPairSync, type KeyObject, randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { jwtVerify } from 'jose';

interface FakeRepo {
  id: number;
  fullName: string;
  private: boolean;
}

interface FakeInstallation {
  id: number;
  account: { login: string; type: string };
  createdAt: string;
  updatedAt: string;
  suspendedAt: string | null;
  repos: FakeRepo[];
}

export interface FakeComment {
  id: number;
  repo: string;
  number: number;
  body: string;
  login: string;
  appId: number | null;
}

interface FakeFile {
  filename: string;
  status: string;
  sha: string | null;
}

export interface RecordedRequest {
  method: string;
  path: string;
  apiVersion: string | undefined;
}

export class FakeGitHub {
  readonly appId = '424242';
  readonly slug = 'vibesec-test';
  readonly privateKey: KeyObject;
  private readonly publicKey: KeyObject;
  private server: Server | null = null;
  url = '';

  readonly installations = new Map<number, FakeInstallation>();
  readonly pulls = new Map<string, FakeFile[]>();
  readonly blobs = new Map<string, Buffer>();
  comments: FakeComment[] = [];
  requests: RecordedRequest[] = [];
  private readonly tokens = new Map<string, { installationId: number; repositoryIds: number[] | null }>();
  private nextCommentId = 9000;

  constructor() {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    this.privateKey = privateKey;
    this.publicKey = publicKey;
  }

  /** GitHub 에서 받은 .pem(PKCS#1)을 base64 한 줄로 만든 값 (GITHUB_APP_PRIVATE_KEY_BASE64 와 같은 모양) */
  privateKeyBase64(): string {
    const pem = this.privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
    return Buffer.from(pem).toString('base64');
  }

  async start(): Promise<void> {
    const server = createServer((req, res) => {
      this.handle(req, res).catch((error) => {
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ message: String(error) }));
      });
    });
    this.server = server;
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    this.url = `http://127.0.0.1:${port}`;
  }

  async stop(): Promise<void> {
    const server = this.server;
    if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  addInstallation(
    id: number,
    login: string,
    repos: FakeRepo[],
    options: { type?: string; changedAt?: Date } = {},
  ): FakeInstallation {
    const at = (options.changedAt ?? new Date()).toISOString();
    const installation = {
      id,
      account: { login, type: options.type ?? 'User' },
      createdAt: at,
      updatedAt: at,
      suspendedAt: null,
      repos,
    };
    this.installations.set(id, installation);
    return installation;
  }

  /** PR 변경 파일 등록. content 가 있으면 blob 으로 저장하고 sha 를 붙인다. */
  setPullFiles(
    fullName: string,
    number: number,
    files: Array<{ filename: string; status?: string; content?: string }>,
  ): void {
    this.pulls.set(
      `${fullName}#${number}`,
      files.map((file) => {
        if (file.content === undefined) return { filename: file.filename, status: file.status ?? 'added', sha: null };
        const blob = Buffer.from(file.content, 'utf8');
        const sha = createHash('sha1').update(blob).digest('hex');
        this.blobs.set(sha, blob);
        return { filename: file.filename, status: file.status ?? 'added', sha };
      }),
    );
  }

  commentsOn(fullName: string, number: number): FakeComment[] {
    return this.comments.filter((c) => c.repo === fullName && c.number === number);
  }

  /** 이 경로 패턴으로 들어온 요청 수 */
  count(method: string, pattern: RegExp): number {
    return this.requests.filter((r) => r.method === method && pattern.test(r.path)).length;
  }

  // ── 요청 처리 ───────────────────────────────────────────

  private send(res: ServerResponse, status: number, body: unknown) {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  }

  private async readBody(req: IncomingMessage): Promise<unknown> {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const text = Buffer.concat(chunks).toString('utf8');
    return text ? JSON.parse(text) : null;
  }

  private bearer(req: IncomingMessage): string | null {
    const header = req.headers.authorization;
    return header?.startsWith('Bearer ') ? header.slice(7) : null;
  }

  /** App JWT: RS256, 발급자 = App ID, 유효 시간 10분 이하 */
  private async verifyAppJwt(req: IncomingMessage): Promise<boolean> {
    const token = this.bearer(req);
    if (!token) return false;
    try {
      const { payload } = await jwtVerify(token, this.publicKey, { algorithms: ['RS256'], issuer: this.appId });
      return typeof payload.exp === 'number' && typeof payload.iat === 'number' && payload.exp - payload.iat <= 660;
    } catch {
      return false;
    }
  }

  /** 설치 토큰이 이 저장소에 접근할 수 있는지 (토큰을 저장소로 좁혔으면 그 저장소만) */
  private tokenFor(req: IncomingMessage, repoFullName?: string) {
    const token = this.bearer(req);
    const grant = token ? this.tokens.get(token) : undefined;
    if (!grant) return null;
    if (!repoFullName) return grant;
    const installation = this.installations.get(grant.installationId);
    const repo = installation?.repos.find((r) => r.fullName.toLowerCase() === repoFullName.toLowerCase());
    if (!repo) return null;
    if (grant.repositoryIds && !grant.repositoryIds.includes(repo.id)) return null;
    return grant;
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', 'http://fake');
    const path = url.pathname;
    const method = req.method ?? 'GET';
    const apiVersion = req.headers['x-github-api-version'];
    this.requests.push({ method, path, apiVersion: typeof apiVersion === 'string' ? apiVersion : undefined });
    const perPage = Number(url.searchParams.get('per_page') ?? 30);
    const page = Number(url.searchParams.get('page') ?? 1);
    const repoOf = (m: RegExpExecArray) => `${decodeURIComponent(m[1] ?? '')}/${decodeURIComponent(m[2] ?? '')}`;

    let m = /^\/app\/installations\/(\d+)\/access_tokens$/.exec(path);
    if (m && method === 'POST') {
      if (!(await this.verifyAppJwt(req))) return this.send(res, 401, { message: 'Bad credentials' });
      const installation = this.installations.get(Number(m[1]));
      if (!installation) return this.send(res, 404, { message: 'Not Found' });
      const body = (await this.readBody(req)) as { repository_ids?: number[] } | null;
      const token = `ghs_${randomBytes(16).toString('hex')}`;
      this.tokens.set(token, { installationId: installation.id, repositoryIds: body?.repository_ids ?? null });
      return this.send(res, 201, { token, expires_at: new Date(Date.now() + 3_600_000).toISOString() });
    }

    m = /^\/app\/installations\/(\d+)$/.exec(path);
    if (m && method === 'GET') {
      if (!(await this.verifyAppJwt(req))) return this.send(res, 401, { message: 'Bad credentials' });
      const installation = this.installations.get(Number(m[1]));
      if (!installation) return this.send(res, 404, { message: 'Not Found' });
      return this.send(res, 200, {
        id: installation.id,
        account: installation.account,
        repository_selection: 'selected',
        target_type: installation.account.type,
        created_at: installation.createdAt,
        updated_at: installation.updatedAt,
        suspended_at: installation.suspendedAt,
      });
    }

    if (path === '/installation/repositories' && method === 'GET') {
      const grant = this.tokenFor(req);
      if (!grant) return this.send(res, 401, { message: 'Bad credentials' });
      const repos = this.installations.get(grant.installationId)?.repos ?? [];
      return this.send(res, 200, {
        total_count: repos.length,
        repositories: repos.slice(0, perPage).map((r) => ({
          id: r.id,
          full_name: r.fullName,
          private: r.private,
          html_url: `https://github.test/${r.fullName}`,
        })),
      });
    }

    m = /^\/repos\/([^/]+)\/([^/]+)\/pulls\/(\d+)\/files$/.exec(path);
    if (m && method === 'GET') {
      if (!this.tokenFor(req, repoOf(m))) return this.send(res, 404, { message: 'Not Found' });
      const files = this.pulls.get(`${repoOf(m)}#${m[3]}`) ?? [];
      return this.send(res, 200, files.slice((page - 1) * perPage, page * perPage));
    }

    m = /^\/repos\/([^/]+)\/([^/]+)\/git\/blobs\/([0-9a-f]+)$/.exec(path);
    if (m && method === 'GET') {
      if (!this.tokenFor(req, repoOf(m))) return this.send(res, 404, { message: 'Not Found' });
      const blob = this.blobs.get(m[3] ?? '');
      if (!blob) return this.send(res, 404, { message: 'Not Found' });
      res.writeHead(200, { 'content-type': 'application/vnd.github.raw', 'content-length': blob.length });
      res.end(blob);
      return;
    }

    m = /^\/repos\/([^/]+)\/([^/]+)\/issues\/(\d+)\/comments$/.exec(path);
    if (m && (method === 'GET' || method === 'POST')) {
      const fullName = repoOf(m);
      if (!this.tokenFor(req, fullName)) return this.send(res, 404, { message: 'Not Found' });
      const number = Number(m[3]);
      if (method === 'GET') {
        const list = this.commentsOn(fullName, number).slice((page - 1) * perPage, page * perPage);
        return this.send(
          res,
          200,
          list.map((c) => ({
            id: c.id,
            body: c.body,
            user: { login: c.login, type: c.appId ? 'Bot' : 'User' },
            performed_via_github_app: c.appId ? { id: c.appId } : null,
          })),
        );
      }
      const body = (await this.readBody(req)) as { body: string };
      const comment = {
        id: this.nextCommentId++,
        repo: fullName,
        number,
        body: body.body,
        login: `${this.slug}[bot]`,
        appId: Number(this.appId),
      };
      this.comments.push(comment);
      return this.send(res, 201, { id: comment.id });
    }

    m = /^\/repos\/([^/]+)\/([^/]+)\/issues\/comments\/(\d+)$/.exec(path);
    if (m && method === 'PATCH') {
      const fullName = repoOf(m);
      if (!this.tokenFor(req, fullName)) return this.send(res, 404, { message: 'Not Found' });
      const id = Number(m[3]);
      const comment = this.comments.find((c) => c.id === id && c.repo === fullName);
      if (!comment) return this.send(res, 404, { message: 'Not Found' });
      // App 은 자기 코멘트만 고칠 수 있다.
      if (comment.appId !== Number(this.appId)) return this.send(res, 403, { message: 'Forbidden' });
      comment.body = ((await this.readBody(req)) as { body: string }).body;
      return this.send(res, 200, { id: comment.id });
    }

    return this.send(res, 404, { message: `fake: ${method} ${path}` });
  }
}
