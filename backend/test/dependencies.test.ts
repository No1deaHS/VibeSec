/**
 * 의존성 점검: package.json·lock 해석, OSV·npm 응답 판정, 외부 조회 실패 처리.
 * 외부 API 는 가짜 구현이나 가짜 fetch 로 바꿔 네트워크 없이 검사한다.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  type Advisory,
  type AdvisorySource,
  compareVersions,
  DependencyChecker,
  minimumVersion,
  NpmRegistryClient,
  OsvClient,
  type PackageInfo,
  parseManifest,
  type RegistrySource,
} from '../src/pipeline/dependencies.js';

const MANIFEST = `{
  "name": "demo",
  "dependencies": {
    "lodash": "^4.17.15",
    "next": "16.2.0",
    "local-lib": "file:../lib",
    "my-fork": "user/repo#main",
    "ky": "npm:ky@^1.2.0"
  },
  "devDependencies": {
    "reqeust-helper": "^1.0.0"
  }
}`;

const LOCK = JSON.stringify({
  lockfileVersion: 3,
  packages: {
    '': { name: 'demo' },
    'node_modules/lodash': { version: '4.17.15' },
    'node_modules/next': { version: '16.2.0' },
    'node_modules/next/node_modules/semver': { version: '7.0.0' },
  },
});

describe('package.json 해석', () => {
  it('lock 파일의 설치 버전을 쓰고, 없으면 범위의 최소 버전을 쓴다. 비레지스트리 의존성은 뺀다', () => {
    const deps = parseManifest(MANIFEST, LOCK);
    expect(deps.map((d) => [d.name, d.registryName, d.version, d.exact, d.line])).toEqual([
      ['lodash', 'lodash', '4.17.15', true, 4],
      ['next', 'next', '16.2.0', true, 5],
      ['ky', 'ky', '1.2.0', false, 8],
      ['reqeust-helper', 'reqeust-helper', '1.0.0', false, 11],
    ]);
    expect(parseManifest('{ 깨진 json')).toEqual([]);
    // lock 파일이 없어도 정확한 버전으로 적었으면 설치 버전을 아는 것으로 본다
    expect(parseManifest('{"dependencies":{"lodash":"4.17.15","ms":"^2.1.0"}}').map((d) => d.exact)).toEqual([
      true,
      false,
    ]);
  });

  it('범위의 최소 버전', () => {
    expect(minimumVersion('^4.17.1')).toBe('4.17.1');
    expect(minimumVersion('~2')).toBe('2.0.0');
    expect(minimumVersion('>=1.2 <2')).toBe('1.2.0');
    expect(minimumVersion('1.x')).toBe('1.0.0');
    expect(minimumVersion('^1.0.0-beta.2 || ^2')).toBe('1.0.0-beta.2');
    expect(minimumVersion('*')).toBeNull();
    expect(minimumVersion('<2.0.0')).toBeNull();
    expect(minimumVersion('latest')).toBeNull();
  });

  it('버전 비교 (프리릴리스는 정식보다 앞)', () => {
    expect(compareVersions('4.17.21', '4.17.15')).toBeGreaterThan(0);
    expect(compareVersions('1.10.0', '1.9.9')).toBeGreaterThan(0);
    expect(compareVersions('2.0.0-rc.1', '2.0.0')).toBeLessThan(0);
    expect(compareVersions('v1.0.0', '1.0.0')).toBe(0);
  });
});

const LODASH_ADVISORIES: Advisory[] = [
  {
    id: 'GHSA-35jh-r3h4-6jhm',
    aliases: ['CVE-2021-23337'],
    summary: 'Command Injection in lodash',
    severity: 'HIGH',
    fixed: { lodash: ['4.17.21'] },
  },
  {
    id: 'GHSA-p6mc-m468-83gw',
    aliases: ['CVE-2020-8203'],
    summary: 'Prototype Pollution in lodash',
    severity: 'MEDIUM',
    fixed: { lodash: ['4.17.19'] },
  },
];

class FakeAdvisories implements AdvisorySource {
  readonly queries: Array<Array<{ name: string; version: string }>> = [];
  constructor(private readonly fail = false) {}
  async query(packages: Array<{ name: string; version: string }>): Promise<Advisory[][]> {
    this.queries.push(packages);
    if (this.fail) throw new Error('OSV 장애');
    return packages.map((p) => (p.name === 'lodash' && p.version === '4.17.15' ? LODASH_ADVISORIES : []));
  }
}

const NOW = new Date('2026-10-13T00:00:00Z');
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000);

class FakeRegistry implements RegistrySource {
  readonly asked: string[] = [];
  constructor(private readonly packages: Record<string, PackageInfo | 'error'>) {}
  async inspect(name: string): Promise<PackageInfo> {
    this.asked.push(name);
    const info = this.packages[name];
    if (info === 'error') throw new Error('npm 장애');
    return info ?? { exists: true, createdAt: null, weeklyDownloads: 1_000_000 };
  }
}

describe('DependencyChecker', () => {
  const files = [
    { path: 'web/package.json', content: MANIFEST },
    { path: 'web/package-lock.json', content: LOCK },
  ];

  it('알려진 취약 버전은 가장 높은 심각도로, 모든 취약점을 고치는 최소 버전을 안내한다', async () => {
    const checker = new DependencyChecker(new FakeAdvisories(), new FakeRegistry({}), undefined, () => NOW);
    const [vuln] = (await checker.check(files)).filter((r) => r.finding.ruleCode === 'VS-VULN-DEP');
    expect(vuln?.path).toBe('web/package.json');
    expect(vuln?.finding).toMatchObject({ severity: 'HIGH', confidence: 'HIGH', startLine: 4 });
    expect(vuln?.finding.message).toContain('lodash@4.17.15 에 알려진 취약점 2건');
    expect(vuln?.finding.message).toContain('GHSA-35jh-r3h4-6jhm(CVE-2021-23337)');
    expect(vuln?.finding.message).toContain('4.17.21 이상으로 올리세요');
  });

  it('레지스트리에 없는 이름, 갓 생긴 저인기 패키지를 알리고, 오래되거나 인기 있는 패키지는 넘어간다', async () => {
    const registry = new FakeRegistry({
      'reqeust-helper': { exists: false, createdAt: null, weeklyDownloads: null },
      ky: { exists: true, createdAt: daysAgo(12), weeklyDownloads: 40 },
      next: { exists: true, createdAt: daysAgo(3000), weeklyDownloads: 30 },
    });
    const checker = new DependencyChecker(new FakeAdvisories(), registry, undefined, () => NOW);
    const unknown = (await checker.check(files)).filter((r) => r.finding.ruleCode === 'VS-UNKNOWN-PKG');
    expect(unknown.map((r) => [r.finding.startLine, r.finding.severity])).toEqual([
      [8, 'MEDIUM'], // ky: 12일 전 생성 + 주간 40회
      [11, 'HIGH'], // reqeust-helper: 없음
    ]);
    expect(unknown[1]?.finding.message).toContain('npm 공개 레지스트리에 없는 패키지');
    expect(unknown[0]?.finding.message).toContain('12일 전에 처음 올라온 패키지');
    expect(registry.asked.sort()).toEqual(['ky', 'lodash', 'next', 'reqeust-helper']);
  });

  it('외부 조회가 실패해도 스캔을 멈추지 않고 그 부분만 건너뛴다', async () => {
    const checker = new DependencyChecker(
      new FakeAdvisories(true),
      new FakeRegistry({
        lodash: 'error',
        'reqeust-helper': { exists: false, createdAt: null, weeklyDownloads: null },
      }),
      { warn: () => undefined },
      () => NOW,
    );
    const results = await checker.check(files);
    expect(results.map((r) => r.finding.ruleCode)).toEqual(['VS-UNKNOWN-PKG']);
  });

  it('package.json 이 없으면 외부 조회를 하지 않는다', async () => {
    const advisories = new FakeAdvisories();
    const registry = new FakeRegistry({});
    await new DependencyChecker(advisories, registry).check([{ path: 'src/app.js', content: 'x' }]);
    expect(advisories.queries).toEqual([]);
    expect(registry.asked).toEqual([]);
  });
});

describe('외부 API 클라이언트 (가짜 fetch)', () => {
  afterEach(() => vi.unstubAllGlobals());

  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

  it('OSV: querybatch 로 id 를 받고 상세에서 심각도·수정 버전을 읽는다 (입력 순서 유지)', async () => {
    const calls: Array<{ url: string; body?: unknown }> = [];
    vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
      calls.push({ url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (url.endsWith('/v1/querybatch')) {
        return json({ results: [{}, { vulns: [{ id: 'GHSA-35jh-r3h4-6jhm', modified: '2024-01-01T00:00:00Z' }] }] });
      }
      return json({
        id: 'GHSA-35jh-r3h4-6jhm',
        aliases: ['CVE-2021-23337'],
        summary: 'Command Injection in lodash',
        database_specific: { severity: 'MODERATE' },
        affected: [
          {
            package: { name: 'lodash', ecosystem: 'npm' },
            ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
          },
        ],
      });
    });
    const result = await new OsvClient('https://osv.test').query([
      { name: 'react', version: '19.0.0' },
      { name: 'lodash', version: '4.17.15' },
    ]);
    expect(calls[0]).toEqual({
      url: 'https://osv.test/v1/querybatch',
      body: {
        queries: [
          { package: { name: 'react', ecosystem: 'npm' }, version: '19.0.0' },
          { package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.15' },
        ],
      },
    });
    expect(calls[1]?.url).toBe('https://osv.test/v1/vulns/GHSA-35jh-r3h4-6jhm');
    expect(result).toEqual([
      [],
      [
        {
          id: 'GHSA-35jh-r3h4-6jhm',
          aliases: ['CVE-2021-23337'],
          summary: 'Command Injection in lodash',
          severity: 'MEDIUM',
          fixed: { lodash: ['4.17.21'] },
        },
      ],
    ]);
  });

  it('npm: 인기 패키지는 다운로드 수만 보고, 적거나 없으면 패키지 문서로 존재·생성일을 확인한다', async () => {
    const urls: string[] = [];
    vi.stubGlobal('fetch', async (url: string) => {
      urls.push(url);
      if (url.includes('/downloads/point/last-week/react')) return json({ downloads: 50_000_000, package: 'react' });
      if (url.includes('/downloads/point/last-week/@acme/tiny')) return json({ downloads: 3, package: '@acme/tiny' });
      if (url.includes('/downloads/')) return json({ error: 'package not found' }, 404);
      if (url.endsWith('/@acme%2Ftiny'))
        return json({ name: '@acme/tiny', time: { created: '2026-10-01T00:00:00.000Z' } });
      return json({ error: 'Not found' }, 404);
    });
    const client = new NpmRegistryClient('https://registry.test', 'https://downloads.test');
    expect(await client.inspect('react')).toEqual({ exists: true, createdAt: null, weeklyDownloads: 50_000_000 });
    expect(await client.inspect('@acme/tiny')).toEqual({
      exists: true,
      createdAt: new Date('2026-10-01T00:00:00.000Z'),
      weeklyDownloads: 3,
    });
    expect(await client.inspect('reqeust-helper')).toEqual({ exists: false, createdAt: null, weeklyDownloads: null });
    expect(urls).toContain('https://registry.test/@acme%2Ftiny');
    expect(urls.filter((u) => u.startsWith('https://registry.test/react'))).toEqual([]); // 인기 패키지는 문서를 받지 않는다
  });
});
