/**
 * 의존성 점검 (package.json 의 직접 의존성).
 * - VS-VULN-DEP: OSV.dev 에서 설치 버전의 알려진 취약점을 조회한다.
 * - VS-UNKNOWN-PKG: npm 레지스트리에 없는 패키지(AI 가 지어낸 이름일 수 있음)와 갓 생긴 저인기 패키지(슬롭스쿼팅)를 알린다.
 * 외부에는 패키지 이름·버전만 보내고 코드는 보내지 않는다. 조회 실패는 스캔을 멈추지 않고 건너뛴다.
 */
import type { Finding } from '../scanner/analyzer.js';
import { getRule, type RuleCode, SEVERITY_RANK, type Severity } from '../scanner/rules.js';

export interface DeclaredDependency {
  /** package.json 에 적힌 이름 (lock 파일의 node_modules/<이름>) */
  name: string;
  /** 레지스트리에서 받는 실제 패키지 이름 (npm: 별칭이면 원래 이름) */
  registryName: string;
  spec: string;
  /** lock 파일의 설치 버전, 없으면 범위의 최소 버전 */
  version: string | null;
  /** 실제 설치 버전을 안다 (lock 파일에 있거나 "4.17.15" 처럼 정확한 버전으로 적음) */
  exact: boolean;
  line: number;
  startCol: number;
  endCol: number;
}

const SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies'] as const;
const MAX_DEPENDENCIES = 300;

const escapeRegExp = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** 레지스트리에서 받는 의존성의 실제 이름. file:·git·URL·workspace: 같은 비레지스트리 의존성은 null */
function registryNameOf(name: string, spec: string): string | null {
  if (/^(?:file|link|portal|workspace|git|git\+[a-z]+|github|gitlab|bitbucket|https?):/i.test(spec)) return null;
  if (/^[\w.-]+\/[\w.-]+(?:#.*)?$/.test(spec)) return null; // "user/repo" GitHub 단축 표기
  const alias = /^npm:((?:@[^/@]+\/)?[^@]+)/.exec(spec);
  return alias?.[1] ?? name;
}

/** "^4.17.1" → "4.17.1", "~2" → "2.0.0", ">=1.2 <2" → "1.2.0". 최소 버전이 없는 범위("*", "<2", "latest")는 null */
export function minimumVersion(spec: string): string | null {
  const range = (spec.startsWith('npm:') ? spec.slice(spec.lastIndexOf('@') + 1) : spec).split('||')[0]?.trim() ?? '';
  if (!range || /^</.test(range)) return null;
  const m = /(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(-[0-9A-Za-z.-]+)?/.exec(range);
  if (!m) return null;
  const part = (p: string | undefined) => (p && /^\d+$/.test(p) ? p : '0');
  return `${m[1]}.${part(m[2])}.${part(m[3])}${m[4] ?? ''}`;
}

function lockVersions(lock: string | undefined): Map<string, string> {
  const versions = new Map<string, string>();
  if (!lock) return versions;
  try {
    const json = JSON.parse(lock) as {
      packages?: Record<string, { version?: string }>;
      dependencies?: Record<string, { version?: string }>;
    };
    if (json.packages) {
      for (const [key, value] of Object.entries(json.packages)) {
        const name = /^node_modules\/((?:@[^/]+\/)?[^/]+)$/.exec(key)?.[1];
        if (name && value?.version) versions.set(name, value.version);
      }
    } else if (json.dependencies) {
      for (const [name, value] of Object.entries(json.dependencies))
        if (value?.version) versions.set(name, value.version);
    }
  } catch {
    // 형식이 깨진 lock 파일은 무시하고 package.json 범위로 판단한다
  }
  return versions;
}

/** package.json 의 직접 의존성과 각 항목의 위치 */
export function parseManifest(content: string, lock?: string): DeclaredDependency[] {
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(content) as Record<string, unknown>;
  } catch {
    return [];
  }
  const installed = lockVersions(lock);
  const lineStarts = [0, ...[...content.matchAll(/\n/g)].map((m) => (m.index ?? 0) + 1)];
  const position = (offset: number) => {
    let line = 0;
    while (line + 1 < lineStarts.length && (lineStarts[line + 1] ?? 0) <= offset) line++;
    return { line: line + 1, col: offset - (lineStarts[line] ?? 0) + 1 };
  };

  const found: DeclaredDependency[] = [];
  for (const section of SECTIONS) {
    const entries = json[section];
    if (!entries || typeof entries !== 'object') continue;
    const sectionAt = new RegExp(`"${section}"\\s*:`).exec(content)?.index ?? 0;
    for (const [name, rawSpec] of Object.entries(entries as Record<string, unknown>)) {
      if (typeof rawSpec !== 'string') continue;
      const registryName = registryNameOf(name, rawSpec.trim());
      if (!registryName) continue;
      const keyAt = new RegExp(`"${escapeRegExp(name)}"\\s*:`).exec(content.slice(sectionAt));
      const offset = sectionAt + (keyAt?.index ?? 0);
      const start = position(offset);
      const spec = rawSpec.trim();
      const locked = installed.get(name);
      const pinned = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(spec) ? spec.replace(/^v/, '') : null;
      found.push({
        name,
        registryName,
        spec,
        version: locked ?? pinned ?? minimumVersion(spec),
        exact: Boolean(locked ?? pinned),
        line: start.line,
        startCol: start.col,
        endCol: start.col + (keyAt?.[0].length ?? name.length),
      });
    }
  }
  return found.slice(0, MAX_DEPENDENCIES);
}

// ── 외부 조회 (테스트에서는 가짜 구현을 주입) ──────────────────

export interface Advisory {
  id: string;
  aliases: string[];
  summary: string;
  severity: Severity | null;
  /** 패키지 이름별 수정 버전 */
  fixed: Record<string, string[]>;
}

export interface AdvisorySource {
  /** 입력 순서대로 각 패키지 버전의 취약점 */
  query(packages: Array<{ name: string; version: string }>): Promise<Advisory[][]>;
}

export interface PackageInfo {
  exists: boolean;
  createdAt: Date | null;
  weeklyDownloads: number | null;
}

export interface RegistrySource {
  inspect(name: string): Promise<PackageInfo>;
}

async function fetchJson(url: string, init: RequestInit, timeoutMs: number): Promise<Response> {
  return fetch(url, {
    ...init,
    headers: { accept: 'application/json', 'content-type': 'application/json', ...init.headers },
    signal: AbortSignal.timeout(timeoutMs),
  });
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) {
        const index = next++;
        results[index] = await fn(items[index] as T);
      }
    }),
  );
  return results;
}

const GHSA_SEVERITY: Record<string, Severity> = { CRITICAL: 'CRITICAL', HIGH: 'HIGH', MODERATE: 'MEDIUM', LOW: 'LOW' };

/** OSV.dev: querybatch 로 취약점 id 를 받고, 상세(요약·심각도·수정 버전)는 /v1/vulns/{id} 로 받는다. */
export class OsvClient implements AdvisorySource {
  constructor(
    private readonly baseUrl = 'https://api.osv.dev',
    private readonly timeoutMs = 10_000,
    private readonly maxDetails = 60,
  ) {}

  async query(packages: Array<{ name: string; version: string }>): Promise<Advisory[][]> {
    if (packages.length === 0) return [];
    const res = await fetchJson(
      `${this.baseUrl}/v1/querybatch`,
      {
        method: 'POST',
        body: JSON.stringify({
          queries: packages.map((p) => ({ package: { name: p.name, ecosystem: 'npm' }, version: p.version })),
        }),
      },
      this.timeoutMs,
    );
    if (!res.ok) throw new Error(`OSV querybatch ${res.status}`);
    const { results = [] } = (await res.json()) as { results?: Array<{ vulns?: Array<{ id: string }> }> };
    const ids = [...new Set(results.flatMap((r) => (r.vulns ?? []).map((v) => v.id)))].slice(0, this.maxDetails);
    const details = new Map<string, Advisory>();
    await mapLimit(ids, 6, async (id) => {
      const detail = await this.detail(id).catch(() => null);
      if (detail) details.set(id, detail);
    });
    return packages.map((_, i) =>
      (results[i]?.vulns ?? []).map(
        (v) => details.get(v.id) ?? { id: v.id, aliases: [], summary: '', severity: null, fixed: {} },
      ),
    );
  }

  private async detail(id: string): Promise<Advisory | null> {
    const res = await fetchJson(`${this.baseUrl}/v1/vulns/${encodeURIComponent(id)}`, {}, this.timeoutMs);
    if (!res.ok) return null;
    const vuln = (await res.json()) as {
      id: string;
      aliases?: string[];
      summary?: string;
      database_specific?: { severity?: string };
      affected?: Array<{
        package?: { name?: string; ecosystem?: string };
        ranges?: Array<{ events?: Array<{ fixed?: string }> }>;
        ecosystem_specific?: { severity?: string };
      }>;
    };
    const fixed: Record<string, string[]> = {};
    let severity = GHSA_SEVERITY[vuln.database_specific?.severity?.toUpperCase() ?? ''] ?? null;
    for (const affected of vuln.affected ?? []) {
      if (affected.package?.ecosystem !== 'npm' || !affected.package.name) continue;
      const versions = (affected.ranges ?? []).flatMap((r) =>
        (r.events ?? []).flatMap((e) => (e.fixed ? [e.fixed] : [])),
      );
      fixed[affected.package.name] = [...(fixed[affected.package.name] ?? []), ...versions];
      severity ??= GHSA_SEVERITY[affected.ecosystem_specific?.severity?.toUpperCase() ?? ''] ?? null;
    }
    return { id: vuln.id, aliases: vuln.aliases ?? [], summary: vuln.summary ?? '', severity, fixed };
  }
}

/** 이 정도 이상 내려받는 패키지는 생성일을 따로 확인하지 않는다 (패키지 문서는 클 수 있다) */
const POPULAR_WEEKLY_DOWNLOADS = 500;

/** npm: 다운로드 수(작은 응답)를 먼저 보고, 적거나 통계가 없을 때만 패키지 문서로 존재·생성일을 확인한다. */
export class NpmRegistryClient implements RegistrySource {
  constructor(
    private readonly registry = 'https://registry.npmjs.org',
    private readonly downloadsApi = 'https://api.npmjs.org',
    private readonly timeoutMs = 8_000,
  ) {}

  async inspect(name: string): Promise<PackageInfo> {
    let weeklyDownloads: number | null = null;
    const stats = await fetchJson(`${this.downloadsApi}/downloads/point/last-week/${name}`, {}, this.timeoutMs);
    if (stats.ok) {
      weeklyDownloads = ((await stats.json()) as { downloads?: number }).downloads ?? null;
      if ((weeklyDownloads ?? 0) >= POPULAR_WEEKLY_DOWNLOADS) return { exists: true, createdAt: null, weeklyDownloads };
    }
    // 다운로드 통계는 하루 늦게 집계되므로 404 여도 레지스트리에서 다시 확인한다.
    const encoded = name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
    const doc = await fetchJson(`${this.registry}/${encoded}`, {}, this.timeoutMs);
    if (doc.status === 404) return { exists: false, createdAt: null, weeklyDownloads: null };
    if (!doc.ok) throw new Error(`npm registry ${doc.status}`);
    const created = ((await doc.json()) as { time?: { created?: string } }).time?.created;
    return { exists: true, createdAt: created ? new Date(created) : null, weeklyDownloads };
  }
}

// ── 판정 ────────────────────────────────────────────────

/** 숫자 부분만 비교하는 간단한 semver 비교 (프리릴리스는 정식보다 앞) */
export function compareVersions(a: string, b: string): number {
  const parse = (v: string) => {
    const [core = '', pre] = v.replace(/^v/, '').split('-', 2);
    return { nums: core.split('.').map((n) => Number.parseInt(n, 10) || 0), pre: pre ?? null };
  };
  const x = parse(a);
  const y = parse(b);
  for (let i = 0; i < 3; i++) {
    const diff = (x.nums[i] ?? 0) - (y.nums[i] ?? 0);
    if (diff !== 0) return diff;
  }
  if (x.pre === y.pre) return 0;
  if (x.pre === null) return 1;
  if (y.pre === null) return -1;
  return x.pre < y.pre ? -1 : 1;
}

/** 모든 취약점을 고치는 가장 낮은 버전: 취약점마다 현재보다 높은 최소 수정 버전을 고르고 그중 최댓값 */
function upgradeTarget(advisories: Advisory[], name: string, current: string): string | null {
  let target: string | null = null;
  for (const advisory of advisories) {
    const candidates = (advisory.fixed[name] ?? [])
      .filter((v) => compareVersions(v, current) > 0)
      .sort(compareVersions);
    const fix = candidates[0];
    if (!fix) return null; // 수정 버전이 없는 취약점이 있으면 버전 올리기만으로는 해결되지 않는다
    if (!target || compareVersions(fix, target) > 0) target = fix;
  }
  return target;
}

const NEW_PACKAGE_DAYS = 90;
const NEW_PACKAGE_DOWNLOADS = 500;

export interface DependencyFinding {
  path: string;
  finding: Finding;
}

type Logger = { warn: (obj: object, msg?: string) => void };

export class DependencyChecker {
  constructor(
    private readonly advisories: AdvisorySource,
    private readonly registry: RegistrySource,
    private readonly logger?: Logger,
    private readonly now: () => Date = () => new Date(),
  ) {}

  async check(files: Array<{ path: string; content: string }>): Promise<DependencyFinding[]> {
    const results: DependencyFinding[] = [];
    const manifests = files.filter((f) => /(^|\/)package\.json$/.test(f.path));
    const all = manifests.flatMap((manifest) => {
      const dir = manifest.path.slice(0, manifest.path.lastIndexOf('/') + 1);
      const lock = files.find((f) => f.path === `${dir}package-lock.json`)?.content;
      return parseManifest(manifest.content, lock).map((dep) => ({ path: manifest.path, dep }));
    });
    if (all.length === 0) return results;

    const add = (
      path: string,
      rule: RuleCode,
      dep: DeclaredDependency,
      severity: Severity,
      confidence: Finding['confidence'],
      message: string,
    ) =>
      results.push({
        path,
        finding: {
          ruleCode: rule,
          severity,
          startLine: dep.line,
          endLine: dep.line,
          startCol: dep.startCol,
          endCol: dep.endCol,
          confidence,
          message,
        },
      });

    // 1) 알려진 취약 버전 (OSV)
    const versioned = all.filter((x) => x.dep.version);
    try {
      const found = await this.advisories.query(
        versioned.map((x) => ({ name: x.dep.registryName, version: x.dep.version as string })),
      );
      versioned.forEach(({ path, dep }, i) => {
        const advisories = found[i] ?? [];
        if (advisories.length === 0) return;
        const version = dep.version as string;
        const severityOf = (a: Advisory) => a.severity ?? getRule('VS-VULN-DEP').severity;
        const worst = [...advisories].sort((a, b) => SEVERITY_RANK[severityOf(a)] - SEVERITY_RANK[severityOf(b)])[0];
        const label = (a: Advisory) => {
          const cve = a.aliases.find((x) => x.startsWith('CVE-'));
          return cve ? `${a.id}(${cve})` : a.id;
        };
        const target = upgradeTarget(advisories, dep.registryName, version);
        add(
          path,
          'VS-VULN-DEP',
          dep,
          worst ? severityOf(worst) : getRule('VS-VULN-DEP').severity,
          dep.exact ? 'HIGH' : 'MEDIUM',
          [
            `${dep.registryName}@${version} 에 알려진 취약점 ${advisories.length}건: ${advisories.slice(0, 3).map(label).join(', ')}${advisories.length > 3 ? ' 외' : ''}`,
            worst?.summary ? `— ${worst.summary.slice(0, 160)}.` : '.',
            target
              ? `${target} 이상으로 올리세요.`
              : '수정 버전이 없는 취약점이 있어 대체 패키지나 완화책을 검토하세요.',
            dep.exact ? '' : '(lock 파일이 없어 package.json 범위의 최소 버전 기준입니다)',
          ]
            .filter(Boolean)
            .join(' '),
        );
      });
    } catch (error) {
      this.logger?.warn({ err: (error as Error).message }, '의존성 취약점 조회 실패 — 건너뜀');
    }

    // 2) 레지스트리에 없는 이름·갓 생긴 저인기 패키지 (이름마다 한 번 조회)
    const names = [...new Set(all.map((x) => x.dep.registryName))];
    const infos = new Map<string, PackageInfo | null>();
    await mapLimit(names, 6, async (name) => {
      infos.set(
        name,
        await this.registry.inspect(name).catch((error: Error) => {
          this.logger?.warn({ err: error.message, name }, '패키지 레지스트리 조회 실패 — 건너뜀');
          return null;
        }),
      );
    });
    for (const { path, dep } of all) {
      const info = infos.get(dep.registryName);
      if (!info) continue;
      if (!info.exists) {
        add(
          path,
          'VS-UNKNOWN-PKG',
          dep,
          'HIGH',
          dep.registryName.startsWith('@') ? 'LOW' : 'HIGH',
          `${dep.registryName} 은(는) npm 공개 레지스트리에 없는 패키지입니다. AI 가 지어낸 이름일 수 있고, 누군가 이 이름으로 악성 패키지를 올리면 설치할 때 그 코드가 실행됩니다. 사내(private) 레지스트리 패키지가 아니라면 이름을 확인하세요.`,
        );
        continue;
      }
      if (!info.createdAt) continue;
      const days = Math.floor((this.now().getTime() - info.createdAt.getTime()) / 86_400_000);
      if (days <= NEW_PACKAGE_DAYS && (info.weeklyDownloads ?? 0) < NEW_PACKAGE_DOWNLOADS) {
        add(
          path,
          'VS-UNKNOWN-PKG',
          dep,
          'MEDIUM',
          'MEDIUM',
          `${dep.registryName} 은(는) ${days}일 전에 처음 올라온 패키지이고 주간 다운로드가 ${info.weeklyDownloads ?? 0}회뿐입니다. AI 가 추천한 이름을 노려 미리 올려 둔 악성 패키지(슬롭스쿼팅)일 수 있으니 이름·저장소·관리자를 확인하세요.`,
        );
      }
    }
    return results;
  }
}
