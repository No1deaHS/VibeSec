import { describe, expect, it } from 'vitest';
import { BENCHMARK_CASES } from '../src/benchmark/cases.js';
import { detects, evaluateBenchmark } from '../src/benchmark/evaluate.js';
import { computeScore } from '../src/pipeline/scoring.js';
import { normalizeUploadPath } from '../src/routes/scans.js';
import { analyzeSource } from '../src/scanner/analyzer.js';
import { collectRlsTables, exposedSecretEnv } from '../src/scanner/baas.js';
import { classifyFile } from '../src/scanner/languages.js';
import { RULES } from '../src/scanner/rules.js';
import { isLikelySecretValue, maskSecrets } from '../src/scanner/secrets.js';
import { extractContext } from '../src/scanner/snippet.js';

describe('탐지 정확도 벤치마크 (규칙 16종 × 취약·안전 사례)', () => {
  it.each(BENCHMARK_CASES.map((c) => [c.id, c] as const))('%s', (_id, testCase) => {
    expect(detects(testCase)).toBe(testCase.expected === 'vulnerable');
  });

  it('성과 기준: 10종 이상 탐지, Precision·Recall 80% 이상', () => {
    const report = evaluateBenchmark();
    expect(report.rulesCovered).toBeGreaterThanOrEqual(10);
    expect(report.total.precision).toBeGreaterThanOrEqual(0.8);
    expect(report.total.recall).toBeGreaterThanOrEqual(0.8);
  });
});

describe('분석기', () => {
  it('취약 위치를 1부터 시작하는 줄·열 범위로 돌려준다', () => {
    const code = ['const id = req.query.id;', 'db.query("SELECT * FROM t WHERE id = " + id);'].join('\n');
    const [finding] = analyzeSource('a.js', code, 'javascript').findings;
    expect(finding).toMatchObject({ ruleCode: 'VS-SQLI', startLine: 2, endLine: 2, startCol: 1, confidence: 'HIGH' });
  });

  it('자체 점검에서 나온 오탐: 모듈명 매핑·주석 속 예시 URL 은 시크릿이 아니다', () => {
    const code = [
      '/** 접속 URL 예: postgres://user:pass@host */',
      "const MODULES = { jsonwebtoken: 'jsonwebtoken', apiToken: 'api-token' };",
    ].join('\n');
    expect(analyzeSource('a.ts', code, 'typescript').findings).toEqual([]);
    // 진짜 비밀번호가 든 URL 은 계속 탐지
    const real = analyzeSource('b.ts', "const url = 'postgres://admin:Xk9mQ2vL7p@db:5432/app';", 'typescript');
    expect(real.findings.map((f) => f.ruleCode)).toEqual(['VS-SECRET']);
  });

  it('구문 오류 파일은 실패 사유를 남기고 시크릿 패턴 검사는 계속한다', () => {
    const token = ['gh', 'p_', 'A'.repeat(36)].join('');
    const result = analyzeSource('broken.js', `const = ;\nconst t = "${token}";`, 'javascript');
    expect(result.parseError).toMatch(/구문 분석 실패/);
    expect(result.findings.map((f) => f.ruleCode)).toEqual(['VS-SECRET']);
  });

  it('HTML 은 인라인 <script> 만 분석하고 위치는 원본 HTML 줄 번호 기준이다', () => {
    const html = [
      '<!doctype html>',
      '<html><body>',
      '<div id="post"></div>',
      '<script type="application/ld+json">{"x": "eval(location.hash)"}</script>',
      '<script src="app.js"></script>',
      '<script>',
      '  const params = new URLSearchParams(location.search);',
      // biome-ignore lint/suspicious/noTemplateCurlyInString: 분석 대상 HTML 속 템플릿 리터럴 원문
      '  document.getElementById("post").innerHTML = `<img src="${params.get("img")}">`;',
      '</script>',
      '<script>let broken = ;</script>',
      '</body></html>',
    ].join('\n');
    const result = analyzeSource('post.html', html, 'html');
    expect(result.findings).toEqual([
      expect.objectContaining({ ruleCode: 'VS-XSS', startLine: 8, startCol: 3, confidence: 'HIGH' }),
    ]);
    // 구문 오류가 있는 블록은 사유만 남기고, 다른 블록 분석은 계속한다.
    expect(result.parseError).toMatch(/구문 분석 실패/);
  });

  it('HTML 이벤트 속성·javascript: URL 도 분석하고, 문자 참조(&quot;)를 풀어도 위치는 원본 기준이다', () => {
    const html = [
      '<!-- <button onclick="document.write(location.hash)"> -->',
      '<div title="a > b" onclick="if (a > b) run()">x</div>',
      '<button',
      '  onclick="log(&quot;x&quot;); out.innerHTML = location.hash.slice(1)">미리보기</button>',
      '<a href="javascript:document.write(location.search)">열기</a>',
      `<script>const tpl = '<a href="javascript:document.write(location.hash)">';</script>`,
    ].join('\n');
    const { findings, parseError } = analyzeSource('preview.html', html, 'html');
    expect(parseError).toBeNull();
    expect(findings).toEqual([
      expect.objectContaining({
        ruleCode: 'VS-XSS',
        startLine: 4,
        startCol: 32,
        message: expect.stringMatching(/^onclick 속성: /),
      }),
      expect.objectContaining({
        ruleCode: 'VS-XSS',
        startLine: 5,
        startCol: 21,
        message: expect.stringMatching(/^href 의 javascript: URL: /),
      }),
    ]);
    // 속성 코드의 구문 오류는 원본 줄 번호와 속성 이름으로 알려 준다.
    const broken = analyzeSource('b.html', '<p>\n<button onclick="run(">x</button>', 'html');
    expect(broken.parseError).toMatch(/^2행 onclick 속성 — 구문 분석 실패/);
  });

  it('EJS 는 <%- %> 원문 출력을 원본 줄·열로 알려 주고, <script> 안의 템플릿 태그가 있어도 분석한다', () => {
    const ejs = [
      "<%- include('head') %>",
      '<p>검색어: <%- output.searchTerm %> / <%= output.safe %></p>',
      '<script>',
      "  var api = '<%= baseUrl %>/users';",
      '  var count = <%- JSON.stringify(total) %>;',
      '</script>',
    ].join('\n');
    const result = analyzeSource('views/search.ejs', ejs, 'html');
    expect(result.parseError).toBeNull();
    // '<p>검색어: ' 8글자 뒤 9열, '  var count = ' 14글자 뒤 15열
    expect(result.findings.map((f) => [f.startLine, f.startCol])).toEqual([
      [2, 9],
      [5, 15],
    ]);
  });

  it('.ts 파일의 <T> 형 변환을 JSX 로 오인하지 않는다', () => {
    const result = analyzeSource('a.ts', 'const n = <number>value;\nexport default n;', 'typescript');
    expect(result.parseError).toBeNull();
  });
});

describe('바이브 코딩 스택 (VS-CLIENT-SECRET·VS-OPEN-ACCESS)', () => {
  const rules = (path: string, code: string, language: Parameters<typeof analyzeSource>[2], project?: object) =>
    analyzeSource(path, code, language, project)
      .findings.filter((f) => f.ruleCode === 'VS-CLIENT-SECRET' || f.ruleCode === 'VS-OPEN-ACCESS')
      .map((f) => ({ rule: f.ruleCode, line: f.startLine, confidence: f.confidence }));

  it('공개 접두사 + 서버 전용 이름만 노출로 본다 (공개용으로 만든 키는 제외)', () => {
    for (const name of [
      'NEXT_PUBLIC_OPENAI_API_KEY',
      'VITE_SUPABASE_SERVICE_ROLE_KEY',
      'REACT_APP_STRIPE_SECRET_KEY',
      'EXPO_PUBLIC_DATABASE_URL',
      'NEXT_PUBLIC_ADMIN_PASSWORD',
      'PUBLIC_ANTHROPIC_API_KEY',
    ]) {
      expect(exposedSecretEnv(name), name).toBe(true);
    }
    for (const name of [
      'NEXT_PUBLIC_SUPABASE_ANON_KEY',
      'NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY',
      'NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY',
      'VITE_FIREBASE_API_KEY',
      'NEXT_PUBLIC_MIN_PASSWORD_LENGTH',
      'OPENAI_API_KEY', // 접두사 없음 = 서버 전용
      'SUPABASE_SECRET_KEY',
    ]) {
      expect(exposedSecretEnv(name), name).toBe(false);
    }
  });

  it('API 라우트·서버 폴더의 참조는 신뢰도를 낮추고, 테스트 파일의 dangerouslyAllowBrowser 는 보지 않는다', () => {
    const code = 'const key = process.env.NEXT_PUBLIC_OPENAI_API_KEY;';
    expect(rules('app/api/chat/route.ts', code, 'typescript')).toEqual([
      { rule: 'VS-CLIENT-SECRET', line: 1, confidence: 'MEDIUM' },
    ]);
    expect(rules('components/Chat.tsx', code, 'typescript')).toEqual([
      { rule: 'VS-CLIENT-SECRET', line: 1, confidence: 'HIGH' },
    ]);
    const sdk = 'new OpenAI({ apiKey: "test", dangerouslyAllowBrowser: true });';
    expect(rules('src/chat.test.ts', sdk, 'typescript')).toEqual([]);
  });

  it('다른 마이그레이션 파일에서 RLS 를 켰으면 테이블 생성만으로는 탐지하지 않는다', () => {
    const create = 'create table public.orders (id bigint primary key, user_id uuid references auth.users);';
    const path = 'supabase/migrations/001_orders.sql';
    expect(rules(path, create, 'text')).toEqual([{ rule: 'VS-OPEN-ACCESS', line: 1, confidence: 'MEDIUM' }]);
    const rlsTables = collectRlsTables(['alter table orders enable row level security;']);
    expect(rules(path, create, 'text', { rlsTables })).toEqual([]);
  });

  it('Firestore 하위 경로의 공개 읽기는 허용하고, 쓰기 if true 는 경로와 함께 알린다', () => {
    const firestore = [
      "rules_version = '2';",
      'service cloud.firestore {',
      '  match /databases/{database}/documents {',
      '    match /posts/{postId} {',
      '      allow read: if true;',
      '      allow write: if true;',
      '    }',
      '  }',
      '}',
    ].join('\n');
    const findings = analyzeSource('firestore.rules', firestore, 'text').findings;
    expect(findings.map((f) => f.startLine)).toEqual([6]);
    expect(findings[0]?.message).toContain('/posts/{postId} 경로');
  });

  it('.sql·.rules 파일도 업로드해 점검한다', () => {
    expect(classifyFile('supabase/migrations/001_init.sql')).toEqual({ language: 'text', skipReason: null });
    expect(classifyFile('firestore.rules')).toEqual({ language: 'text', skipReason: null });
  });
});

describe('Fetch API 요청 본문 출처 (Next.js Route Handler·SvelteKit·Hono)', () => {
  const found = (code: string, path = 'app/api/x/route.ts') =>
    analyzeSource(path, code, 'typescript').findings.map((f) => `${f.ruleCode}:${f.confidence}`);
  const handler = (...lines: string[]) => ['export async function POST(req: Request) {', ...lines, '}'].join('\n');

  it('await 한 json()·formData()·text() 값과 그 값을 구조 분해한 변수를 사용자 입력으로 본다', () => {
    expect(found(handler('  const body = await req.json();', '  await fetch(body.webhookUrl);'))).toEqual([
      'VS-SSRF:HIGH',
    ]);
    expect(found(handler('  const { url } = await req.json();', '  await fetch(url);'))).toEqual(['VS-SSRF:HIGH']);
    const sql = handler(
      '  const form = await req.formData();',
      `  await db.query("SELECT * FROM t WHERE name = '" + form.get('name') + "'");`,
    );
    expect(found(sql)).toEqual(['VS-SQLI:HIGH']);
    const file = handler('  const name = await req.text();', "  fs.readFileSync('/data/' + name);");
    expect(found(`import fs from 'fs';\n${file}`)).toEqual(['VS-PATH:HIGH']);
  });

  it('타입이 …Request 인 매개변수, SvelteKit event.request·Hono c.req 의 본문도 출처다', () => {
    const typed = [
      'export async function POST(r: NextRequest) {',
      '  const { url } = await r.json();',
      '  return fetch(url);',
      '}',
    ];
    expect(found(typed.join('\n'))).toEqual(['VS-SSRF:HIGH']);
    const svelte = [
      'export const actions = {',
      '  default: async (event) => {',
      '    const data = await event.request.formData();',
      "    await fetch(String(data.get('url')));",
      '  },',
      '};',
    ];
    expect(found(svelte.join('\n'), 'src/routes/+page.server.ts')).toEqual(['VS-SSRF:HIGH']);
    const hono = [
      "app.post('/hook', async (c) => {",
      '  const { url } = await c.req.json();',
      '  await fetch(url);',
      '});',
    ];
    expect(found(hono.join('\n'), 'src/index.ts')).toEqual(['VS-SSRF:HIGH']);
  });

  it('서버가 부른 fetch 의 응답(res.json())은 요청 본문이 아니다', () => {
    const cron = [
      'export async function GET() {',
      "  const res = await fetch(process.env.CMS_URL + '/settings');",
      '  const settings = await res.json();',
      '  return fetch(settings.revalidateUrl);',
      '}',
    ];
    expect(found(cron.join('\n'))).toEqual([]);
  });

  it('NoSQL 연산자 주입: json() 본문은 객체가 올 수 있고, formData() 값은 항상 문자열이다', () => {
    const json = handler('  const { email } = await req.json();', "  await db.collection('users').findOne({ email });");
    expect(found(json)).toEqual(['VS-NOSQL:HIGH']);
    const form = handler(
      '  const form = await req.formData();',
      "  const email = form.get('email');",
      "  await db.collection('users').findOne({ email });",
    );
    expect(found(form)).toEqual([]);
  });

  it('SSRF: 같은 URL 을 허용 목록·고정 호스트·고정 출처로 검증하면 제외하고, 우회되는 검사는 계속 탐지한다', () => {
    const route = (check: string, url = 'body.url') =>
      found(
        [
          "const ALLOWED = new Set(['hooks.slack.com']);",
          handler('  const body = await req.json();', `  ${check}`, `  await fetch(${url});`),
        ].join('\n'),
      );
    expect(route('const t = new URL(body.url); if (!ALLOWED.has(t.hostname)) return;', 't')).toEqual([]);
    expect(route('if (!ALLOWED.has(new URL(body.url).hostname)) return;')).toEqual([]);
    expect(route("if (new URL(body.url).host !== 'api.example.com') throw new Error('host');")).toEqual([]);
    expect(route("if (!body.url.startsWith('https://hooks.slack.com/')) return;")).toEqual([]);
    // 부분 문자열·끝의 / 가 없는 접두어는 evil-slack.com·hooks.slack.com.evil.com 으로 우회된다
    expect(route("if (!body.url.includes('slack.com')) return;")).toEqual(['VS-SSRF:HIGH']);
    expect(route("if (!body.url.startsWith('https://hooks.slack.com')) return;")).toEqual(['VS-SSRF:HIGH']);
    // 다른 값을 검사했거나 요청을 보낸 뒤에 검사함
    expect(route('if (!ALLOWED.has(body.name)) return;')).toEqual(['VS-SSRF:HIGH']);
    const late = handler(
      '  const body = await req.json();',
      '  await fetch(body.url);',
      '  if (!ALLOWED.has(new URL(body.url).hostname)) return;',
    );
    expect(found(late)).toEqual(['VS-SSRF:HIGH']);
  });

  it('SSRF: 형식만 보는 검사 함수(isString·isValidUrl)나 요청이 보낸 목록은 허용 목록 검증이 아니다', () => {
    const route = (check: string, prelude = '') =>
      found(
        [prelude, handler('  const body = await req.json();', `  ${check}`, '  await fetch(body.url);')].join('\n'),
      );
    expect(route('if (!isString(body.url)) return;')).toEqual(['VS-SSRF:HIGH']);
    expect(route('if (!isValidUrl(body.url)) return;')).toEqual(['VS-SSRF:HIGH']);
    expect(route('if (!checkUrl(body.url)) return;')).toEqual(['VS-SSRF:HIGH']);
    // 목록이 요청 값이거나 요청 값으로 바뀌는 변수, includes 가 부분 문자열 검사가 되는 문자열 상수
    expect(route('if (!body.allowlist.includes(body.url)) return;')).toEqual(['VS-SSRF:HIGH']);
    const reassigned =
      'let allowed = DEFAULT_HOSTS; allowed = body.hosts; if (!allowed.includes(new URL(body.url).hostname)) return;';
    expect(route(reassigned)).toEqual(['VS-SSRF:HIGH']);
    const host = "const HOST = 'hooks.slack.com';";
    expect(route('if (!HOST.includes(new URL(body.url).hostname)) return;', host)).toEqual(['VS-SSRF:HIGH']);
    // 같은 파일에 정의한, 이름에 allow·whitelist·trusted 가 든 검사 함수와 다른 모듈에서 가져온 고정 목록은 검증으로 본다
    const localHost = "const isAllowedHost = (host) => ['api.example.com'].includes(host);";
    expect(route('if (!isAllowedHost(new URL(body.url).hostname)) return;', localHost)).toEqual([]);
    const localUrl = "function isTrustedUrl(url) { return url.startsWith('https://api.example.com/'); }";
    expect(route('if (!isTrustedUrl(body.url)) return;', localUrl)).toEqual([]);
    // 다른 모듈에서 가져온 검사 함수는 구현을 볼 수 없어 이름만으로 믿지 않는다
    const importedCheck = "import { isAllowedHost } from '@/lib/security';";
    expect(route('if (!isAllowedHost(new URL(body.url).hostname)) return;', importedCheck)).toEqual(['VS-SSRF:HIGH']);
    const imported = "import { ALLOWED_HOSTS } from '@/config';";
    expect(route('if (!ALLOWED_HOSTS.has(new URL(body.url).hostname)) return;', imported)).toEqual([]);
  });
});

describe('허용 목록 검증 공통 기준 (VS-PATH·VS-REDIRECT·VS-SSRF)', () => {
  const rules = (code: string) => [
    ...new Set(analyzeSource('a.ts', code, 'typescript').findings.map((f) => f.ruleCode)),
  ];
  const route = (...lines: string[]) => ['export async function POST(req: Request) {', ...lines, '}'].join('\n');
  const readFile = (check: string, prelude = '') =>
    rules(
      [
        "import fs from 'fs';",
        prelude,
        route('  const { name } = await req.json();', `  ${check}`, "  fs.readFileSync('/data/' + name);"),
      ].join('\n'),
    );
  const redirect = (expr: string, prelude = '') =>
    rules(
      [prelude, "app.get('/go', (req, res) => {", `  const next = ${expr};`, '  res.redirect(next);', '});'].join('\n'),
    );
  const fetchUrl = (check: string, prelude = '') =>
    rules(
      [
        prelude,
        route('  const body = await req.json();', '  const u = new URL(body.url);', `  ${check}`, '  await fetch(u);'),
      ].join('\n'),
    );
  const FILES = "const ALLOWED_FILES = ['terms.pdf'];";
  const PATHS = "const ALLOWED = ['/home', '/settings'];";
  const HOSTS = "const ALLOWED_HOSTS = new Set(['api.github.com']);";

  it('경로·리다이렉트도 허용 목록 이름의 함수와 고정 const 목록만 검증으로 본다', () => {
    expect(readFile('if (!isValidFilename(name)) return;')).toEqual(['VS-PATH']);
    expect(readFile("let files = ['terms.pdf']; if (!files.includes(name)) return;")).toEqual(['VS-PATH']);
    const localFile = `${FILES}\nconst isAllowedFile = (name) => ALLOWED_FILES.includes(name);`;
    expect(readFile('if (!isAllowedFile(name)) return;', localFile)).toEqual([]);
    expect(readFile('if (!isAllowedFile(name)) return;', "import { isAllowedFile } from './files';")).toEqual([
      'VS-PATH',
    ]);
    expect(readFile('if (!ALLOWED_FILES.includes(name)) return;', FILES)).toEqual([]);
    expect(redirect("isValidUrl(req.query.next) ? req.query.next : '/'")).toEqual(['VS-REDIRECT']);
    expect(redirect("req.body.allowed.includes(req.query.next) ? req.query.next : '/'")).toEqual(['VS-REDIRECT']);
    const localCheck = `${PATHS}\nconst isAllowedRedirect = (value) => ALLOWED.includes(value);`;
    expect(redirect("isAllowedRedirect(req.query.next) ? req.query.next : '/'", localCheck)).toEqual([]);
    expect(redirect("['/home', '/me'].includes(req.query.next) ? req.query.next : '/'")).toEqual([]);
    // 리다이렉트는 다른 모듈에서 가져온 검사 함수를 이름만으로 믿지 않는다 (Juice Shop 의 isRedirectAllowed 는 부분 문자열 검사)
    const imported = "import * as security from '../lib/insecurity';";
    expect(redirect("security.isRedirectAllowed(req.query.next) ? req.query.next : '/'", imported)).toEqual([
      'VS-REDIRECT',
    ]);
  });

  it('조건식은 검증 방향과 반대 갈래를 본다: 검증이 참일 때 입력을 쓰고, 다른 갈래는 입력이 아니어야 한다', () => {
    expect(redirect("ALLOWED.includes(req.query.next) ? req.query.next : '/'", PATHS)).toEqual([]);
    expect(redirect("ALLOWED.includes(req.query.next) ? '/' : req.query.next", PATHS)).toEqual(['VS-REDIRECT']);
    expect(redirect('ALLOWED.includes(req.query.next) ? req.query.next : req.query.back', PATHS)).toEqual([
      'VS-REDIRECT',
    ]);
  });

  it('고정 목록이라도 요청을 처리하는 함수 안에서 바꾸면(push·add·set·splice·대입) 검증이 아니다', () => {
    const add = 'ALLOWED_HOSTS.add(body.host); if (!ALLOWED_HOSTS.has(u.hostname)) return;';
    expect(fetchUrl(add, HOSTS)).toEqual(['VS-SSRF']);
    const callback = 'body.extra.forEach((h) => ALLOWED_HOSTS.add(h)); if (!ALLOWED_HOSTS.has(u.hostname)) return;';
    expect(fetchUrl(callback, HOSTS)).toEqual(['VS-SSRF']);
    expect(readFile('ALLOWED_FILES.push(name); if (!ALLOWED_FILES.includes(name)) return;', FILES)).toEqual([
      'VS-PATH',
    ]);
    expect(readFile('ALLOWED_FILES[0] = name; if (!ALLOWED_FILES.includes(name)) return;', FILES)).toEqual(['VS-PATH']);
    expect(fetchUrl('const LIST = new Set(body.hosts); if (!LIST.has(u.hostname)) return;')).toEqual(['VS-SSRF']);
    // 모듈을 불러올 때 설정값으로 한 번 채우는 것은 요청과 상관없다
    const configured = `${HOSTS}\nALLOWED_HOSTS.add(process.env.EXTRA_HOST);`;
    expect(fetchUrl('if (!ALLOWED_HOSTS.has(u.hostname)) return;', configured)).toEqual([]);
  });

  it('뜻이 반대인 이름(isDisallowedHost)은 참이면 위험한 방향의 검증으로 본다', () => {
    const deny = "const isDisallowedHost = (host) => ['localhost', '169.254.169.254'].includes(host);";
    expect(fetchUrl('if (isDisallowedHost(u.hostname)) return;', deny)).toEqual([]);
    expect(fetchUrl("if (isDisallowedHost(u.hostname)) console.warn('차단 대상');", deny)).toEqual(['VS-SSRF']);
    expect(fetchUrl('if (!isDisallowedHost(u.hostname)) return;', deny)).toEqual(['VS-SSRF']);
    // 가져온 함수는 이름만으로 믿지 않는다
    const importedDeny = "import { isDisallowedHost } from '@/lib/net';";
    expect(fetchUrl('if (isDisallowedHost(u.hostname)) return;', importedDeny)).toEqual(['VS-SSRF']);
    const pathDeny = "function isNotAllowedPath(name) { return name.includes('..'); }";
    expect(readFile('if (isNotAllowedPath(name)) return;', pathDeny)).toEqual([]);
    const localDeny = "function isDisallowedRedirect(value) { return !['/home'].includes(value); }";
    expect(redirect("isDisallowedRedirect(req.query.next) ? '/' : req.query.next", localDeny)).toEqual([]);
  });

  it('리다이렉트 목적지: 상태 코드가 앞이면 마지막 인자, 아니면 첫 인자. new URL(값, req.url) 은 값으로 판단한다', () => {
    const next = (...lines: string[]) => rules(`import { NextResponse } from 'next/server';\n${route(...lines)}`);
    expect(
      next('  const { next } = await req.json();', '  return NextResponse.redirect(new URL(next, req.url), 303);'),
    ).toEqual(['VS-REDIRECT']);
    expect(
      next(
        '  const { next } = await req.json();',
        '  const dest = new URL(next, req.url);',
        '  return NextResponse.redirect(dest, 303);',
      ),
    ).toEqual(['VS-REDIRECT']);
    const guarded = "  const target = ALLOWED.includes(next) ? next : '/home';";
    expect(
      rules(
        [
          PATHS,
          `import { NextResponse } from 'next/server';`,
          route(
            '  const { next } = await req.json();',
            guarded,
            '  return NextResponse.redirect(new URL(target, req.url), 303);',
          ),
        ].join('\n'),
      ),
    ).toEqual([]);
    // 기준 URL 이 요청 값이면 같은 사이트가 아니다
    expect(
      rules(
        [
          PATHS,
          route(
            '  const { next, base } = await req.json();',
            guarded,
            '  return NextResponse.redirect(new URL(target, base));',
          ),
        ].join('\n'),
      ),
    ).toEqual(['VS-REDIRECT']);
    expect(rules("app.get('/a', (req, res) => res.redirect(301, req.query.url));")).toEqual(['VS-REDIRECT']);
    expect(rules("router.get('/a', (ctx) => ctx.redirect(ctx.query.next, '/'));")).toEqual(['VS-REDIRECT']);
  });
});

describe('검증 인식 후속 (new URL 기준 주소·멤버 식·모양 검사·Fetch·Next.js 리다이렉트)', () => {
  const rules = (code: string, path = 'app/x/route.tsx') => [
    ...new Set(analyzeSource(path, code, 'typescript').findings.map((f) => f.ruleCode)),
  ];
  const route = (...lines: string[]) => ['export async function POST(req: Request) {', ...lines, '}'].join('\n');
  const nextServer = "import { NextResponse } from 'next/server';";
  const login = (expr: string, prelude = '') =>
    rules(
      [
        prelude,
        "app.get('/l', (req, res) => {",
        "  const next = String(req.query.next ?? '/');",
        `  res.redirect(${expr});`,
        '});',
      ].join('\n'),
    );

  it('new URL(고정 경로, 기준): 기준이 요청 값이면 탐지하고, 요청 자신의 주소·현재 페이지·절대 경로면 같은 곳이다', () => {
    const body = '  const body = await req.json();';
    expect(
      rules([nextServer, route(body, "  return NextResponse.redirect(new URL('/home', body.base));")].join('\n')),
    ).toEqual(['VS-REDIRECT']);
    expect(rules(route(body, "  return fetch(new URL('/api/health', body.apiBase));"))).toEqual(['VS-SSRF']);
    expect(
      rules([nextServer, route("  return NextResponse.redirect(new URL('/login', req.nextUrl));")].join('\n')),
    ).toEqual([]);
    expect(rules(route(body, "  return fetch(new URL('https://api.example.com/v1', body.region));"))).toEqual([]);
    expect(rules("link.href = new URL('/docs', location.origin).href;", 'public/app.js')).toEqual([]);
    // 기준 주소를 허용 목록으로 검사했으면 안전
    const checked = [
      "const ALLOWED_HOSTS = new Set(['api.partner.com']);",
      route(
        body,
        '  const base = new URL(body.apiBase);',
        '  if (!ALLOWED_HOSTS.has(base.hostname)) return;',
        "  return fetch(new URL('/api', base));",
      ),
    ];
    expect(rules(checked.join('\n'))).toEqual([]);
  });

  it('변수에 담지 않은 요청 값(req.query.file·body.file)도 같은 멤버 식을 검사했으면 검증이다', () => {
    const express = (checked: string) =>
      rules(
        [
          "const FILES = ['a.pdf'];",
          "app.get('/f', (req, res) => {",
          `  if (!FILES.includes(${checked})) return res.sendStatus(404);`,
          "  res.send(fs.readFileSync('/data/' + req.query.file));",
          '});',
        ].join('\n'),
      );
    expect(express('req.query.file')).toEqual([]);
    expect(express('req.query.name')).toEqual(['VS-PATH']);
    const handler = route(
      '  const body = await req.json();',
      '  if (!FILES.includes(body.file)) return new Response(null, { status: 404 });',
      "  return new Response(fs.readFileSync('/data/' + body.file));",
    );
    expect(rules(`const FILES = ['a.pdf'];\n${handler}`)).toEqual([]);
  });

  it("리다이렉트: '/' 로 시작하는지 보는 모양 검사는 우회되고(/\\evil.com), URL 파서로 해석한 출처 비교는 인정한다", () => {
    expect(login("next.startsWith('/') && !next.startsWith('//') ? next : '/'")).toEqual(['VS-REDIRECT']);
    expect(login("/^\\/(?!\\/)/.test(next) ? next : '/'")).toEqual(['VS-REDIRECT']);
    expect(login("next.startsWith('https://app.example.com/') ? next : '/'")).toEqual([]);
    const origin = "const APP_ORIGIN = 'https://app.example.com';";
    const parsed = "new URL(next, APP_ORIGIN).origin === APP_ORIGIN ? next : '/'";
    expect(login(parsed, origin)).toEqual([]);
    const own = route(
      "  const next = new URL(req.url).searchParams.get('next') ?? '/';",
      '  const sameSite = new URL(next, req.url).origin === new URL(req.url).origin;',
      "  return NextResponse.redirect(new URL(sameSite ? next : '/', req.url));",
    );
    expect(rules([nextServer, own].join('\n'))).toEqual([]);
    // 링크 주소(javascript: 차단)에는 '/' 로 시작하는지 보는 검사로 충분하다
    const link =
      "const u = new URLSearchParams(location.search).get('u') ?? '';\nlink.href = u.startsWith('/') ? u : '#';";
    expect(rules(link, 'public/app.js')).toEqual([]);
  });

  it('Response.redirect(url)·next/navigation 의 redirect()·permanentRedirect() 도 리다이렉트 지점이다', () => {
    expect(
      rules(route('  const { returnUrl } = await req.json();', '  return Response.redirect(returnUrl, 302);')),
    ).toEqual(['VS-REDIRECT']);
    expect(rules(route("  return Response.redirect(new URL('/login', req.url), 302);"))).toEqual([]);
    const page = (body: string) =>
      rules(
        [
          "'use client';",
          "import { permanentRedirect, redirect, useSearchParams } from 'next/navigation';",
          'export default function Page() {',
          "  const next = useSearchParams().get('next') ?? '/';",
          `  ${body}`,
          '}',
        ].join('\n'),
        'app/done/page.tsx',
      );
    expect(page('redirect(next);')).toEqual(['VS-REDIRECT']);
    expect(page('permanentRedirect(next);')).toEqual(['VS-REDIRECT']);
    expect(page("redirect('/dashboard');")).toEqual([]);
  });
});

describe('리다이렉트 if 문 검증·Next.js 입력 출처·검사 뒤 재대입', () => {
  const rules = (path: string, ...lines: string[]) => [
    ...new Set(analyzeSource(path, lines.join('\n'), 'typescript').findings.map((f) => f.ruleCode)),
  ];
  const ALLOWED = "const ALLOWED = ['/home', '/settings'];";
  const login = (...body: string[]) =>
    rules(
      'routes/a.js',
      ALLOWED,
      "app.get('/l', (req, res) => {",
      "  const next = String(req.query.next ?? '/');",
      ...body,
      '});',
    );

  it('리다이렉트도 if 문 검증을 인정한다: 벗어나면 돌아가야 하고, 경고만 찍거나 방향이 반대면 탐지한다', () => {
    expect(login("  if (!ALLOWED.includes(next)) return res.redirect('/');", '  res.redirect(next);')).toEqual([]);
    expect(
      login("  if (!ALLOWED.includes(req.query.next)) return res.redirect('/');", '  res.redirect(req.query.next);'),
    ).toEqual([]);
    expect(
      login("  if (!ALLOWED.includes(next)) console.warn('허용되지 않은 이동', next);", '  res.redirect(next);'),
    ).toEqual(['VS-REDIRECT']);
    expect(login("  if (ALLOWED.includes(next)) return res.redirect('/');", '  res.redirect(next);')).toEqual([
      'VS-REDIRECT',
    ]);
    // 우회되는 모양 검사는 if 문에서도 검증이 아니다
    expect(login("  if (!next.startsWith('/')) return res.redirect('/');", '  res.redirect(next);')).toEqual([
      'VS-REDIRECT',
    ]);
  });

  it('page 의 searchParams prop (await·props.searchParams·구조 분해)은 사용자 입력이다', () => {
    const redirectPage = [
      "import { redirect } from 'next/navigation';",
      'export default async function Page({ searchParams }: { searchParams: Promise<{ next?: string }> }) {',
      '  const { next } = await searchParams;',
      "  redirect(next ?? '/');",
      '}',
    ];
    expect(rules('app/go/page.tsx', ...redirectPage)).toEqual(['VS-REDIRECT']);
    expect(rules('components/Go.tsx', ...redirectPage)).toEqual([]);
    const props = [
      'export default async function Page(props) {',
      '  const sp = await props.searchParams;',
      '  return fetch(sp.url);',
      '}',
    ];
    expect(rules('src/app/preview/page.tsx', ...props)).toEqual(['VS-SSRF']);
    const file = [
      "import fs from 'fs';",
      'export default function Page({ searchParams }) {',
      "  return fs.readFileSync('/d/' + searchParams.f);",
      '}',
    ];
    expect(rules('app/files/page.tsx', ...file)).toEqual(['VS-PATH']);
    const metadata = [
      'export async function generateMetadata({ searchParams }) {',
      '  return fetch((await searchParams).src);',
      '}',
    ];
    expect(rules('app/x/page.tsx', ...metadata)).toEqual(['VS-SSRF']);
    // searchParams 가 아닌 prop 은 사용자 입력이 아니다
    expect(
      rules('app/x/page.tsx', 'export default async function Page({ title }) {', '  return fetch(title);', '}'),
    ).toEqual([]);
  });

  it("서버 액션('use server')의 인자는 FormData 든 다른 값이든 사용자 입력이다", () => {
    const fileAction = (...body: string[]) => rules('app/actions.ts', "'use server';", ...body);
    expect(
      fileAction(
        'export async function create(formData: FormData) {',
        "  await fetch(String(formData.get('url')));",
        '}',
      ),
    ).toEqual(['VS-SSRF']);
    expect(
      fileAction(
        'export async function remove(id: string) {',
        "  await db.query('DELETE FROM t WHERE id = ' + id);",
        '}',
      ),
    ).toEqual(['VS-SQLI']);
    expect(
      fileAction(
        "import { redirect } from 'next/navigation';",
        'export const login = async (formData: FormData) => {',
        "  redirect(String(formData.get('next')));",
        '};',
      ),
    ).toEqual(['VS-REDIRECT']);
    // export 하지 않은 도우미 함수는 액션이 아니다
    expect(fileAction('async function notify(url: string) {', '  await fetch(url);', '}')).toEqual([]);
    const inline = [
      'export default function Page() {',
      '  async function save(formData: FormData) {',
      "    'use server';",
      "    await fetch(String(formData.get('hook')));",
      '  }',
      '  return <form action={save} />;',
      '}',
    ];
    expect(rules('app/settings/page.tsx', ...inline)).toEqual(['VS-SSRF']);
  });

  it('검사한 뒤 같은 변수·멤버 식(또는 상위 객체)에 다시 대입하면 검증이 아니다', () => {
    const files = (...body: string[]) =>
      rules(
        'routes/f.js',
        "const FILES = ['a.pdf'];",
        "app.get('/f', (req, res) => {",
        ...body,
        "  res.send(fs.readFileSync('/d/' + req.query.file));",
        '});',
      );
    const check = '  if (!FILES.includes(req.query.file)) return res.sendStatus(404);';
    expect(files(check)).toEqual([]);
    expect(files(check, '  req.query.file = req.query.fallback;')).toEqual(['VS-PATH']);
    expect(files(check, '  req.query = req.body;')).toEqual(['VS-PATH']);
    expect(files('  req.query.file = String(req.query.file).trim();', check)).toEqual([]);
    const redirect = login(
      "  if (!ALLOWED.includes(req.query.next)) return res.redirect('/');",
      '  req.query.next = req.query.back;',
      '  res.redirect(req.query.next);',
    );
    expect(redirect).toEqual(['VS-REDIRECT']);
  });

  it('page·layout·route 의 동적 경로 params (await·구조 분해·props.params·context.params)는 사용자 입력이다', () => {
    const read = "  return fs.readFileSync('/d/' + name);";
    expect(
      rules(
        'app/f/[name]/page.tsx',
        "import fs from 'fs';",
        'export default async function Page({ params }) {',
        '  const { name } = await params;',
        read,
        '}',
      ),
    ).toEqual(['VS-PATH']);
    expect(
      rules(
        'app/[name]/layout.tsx',
        "import fs from 'fs';",
        'export default async function Layout(props) {',
        '  const { name } = await props.params;',
        read,
        '}',
      ),
    ).toEqual(['VS-PATH']);
    const route = (...lines: string[]) => rules('app/api/x/[name]/route.ts', "import fs from 'fs';", ...lines);
    expect(
      route('export async function GET(req, { params }) {', '  const { name } = await params;', read, '}'),
    ).toEqual(['VS-PATH']);
    expect(
      route(
        'export const DELETE = async (req, context) => {',
        '  const name = (await context.params).name;',
        read,
        '};',
      ),
    ).toEqual(['VS-PATH']);
    // Next.js 14 처럼 Promise 가 아닌 params, 구조 분해한 경로 조각
    expect(route('export function GET(req, { params: { name } }) {', read, '}')).toEqual(['VS-PATH']);
    // HTTP 메서드가 아닌 함수, layout 의 searchParams(받지 않음), 다른 폴더의 파일은 출처가 아니다
    expect(
      route('export async function helper(req, { params }) {', '  const { name } = await params;', read, '}'),
    ).toEqual([]);
    expect(
      rules(
        'components/x/page.tsx',
        "import fs from 'fs';",
        'export default async function Page({ params }) {',
        '  const { name } = await params;',
        read,
        '}',
      ),
    ).toEqual([]);
  });
});

describe('보안 가이드', () => {
  it('모든 규칙 가이드의 안전한 코드는 그 규칙으로 탐지하지 않는다', () => {
    for (const rule of RULES) {
      const block = /## 안전한 코드\s*```(\w+)\n([\s\S]*?)```/.exec(rule.guideMd);
      expect(block, rule.code).not.toBeNull();
      const [, lang = 'js', code = ''] = block ?? [];
      const [path, language] =
        lang === 'sql' || lang === 'json' ? [`guide.${lang}`, 'text' as const] : ['guide.ts', 'typescript' as const];
      const found = analyzeSource(path, code, language).findings.filter((f) => f.ruleCode === rule.code);
      expect(found, rule.code).toEqual([]);
    }
  });
});

describe('시크릿 마스킹', () => {
  it('비밀번호 리터럴과 토큰 값을 가린다', () => {
    const token = ['sk', '_live_', 'Q'.repeat(24)].join('');
    const masked = maskSecrets(`const DB_PASSWORD = 'Tr0ub4dor&3x!';\nconst key = "${token}";`);
    expect(masked).not.toContain('Tr0ub4dor&3x!');
    expect(masked).not.toContain(token);
    expect(masked).toContain("DB_PASSWORD = 'Tr0u*");
  });

  it('접속 URL 의 비밀번호를 가린다', () => {
    expect(maskSecrets('postgres://admin:hunter22pw@db:5432/app')).toBe('postgres://admin:****@db:5432/app');
  });

  it('AI 로 보내는 문맥에도 마스킹이 적용된다', () => {
    const context = extractContext("const apiKey = 'AbCdEf123456XyZ';\nfoo();", 1, 1);
    expect(context).not.toContain('AbCdEf123456XyZ');
  });

  it('.env·YAML 처럼 따옴표 없는 값과 사용자명 없는 접속 URL 도 가린다', () => {
    // 프로젝트 폴더를 통째로 스캔했을 때 .env 값이 마스킹되지 않고 AI 로 전송되던 문제의 회귀 테스트 (가짜 값)
    const secrets = ['Fake9PgPassw0rdXyz', 'Fake7RedisPassQwe', '0123456789abcdef0123456789abcdef'];
    const env = [
      `POSTGRES_PASSWORD=${secrets[0]}`,
      `export REDIS_PASSWORD=${secrets[1]}`,
      `REDIS_URL=redis://:${secrets[1]}@127.0.0.1:6379/0`,
      `jwt_secret: ${secrets[2]}`,
      'NODE_ENV=development',
    ].join('\n');
    const context = extractContext(env, 1, 1);
    for (const value of secrets) expect(context).not.toContain(value);
    expect(context).toContain('NODE_ENV=development');
  });

  it.each([
    'your-api-key-here',
    'changeme',
    '********',
    'process.env.SECRET',
    'short',
  ])('자리표시자 "%s" 는 시크릿이 아니다', (value) => {
    expect(isLikelySecretValue(value)).toBe(false);
  });

  it('번역 문구처럼 영문 밖 글자가 대부분인 값은 시크릿이 아니다 (비ASCII 기호 하나 섞인 비밀번호는 시크릿)', () => {
    expect(isLikelySecretValue('กรุณาระบุรหัสผ่าน')).toBe(false);
    expect(isLikelySecretValue('パスワードを入力してください')).toBe(false);
    expect(isLikelySecretValue('0Y8rMnww$*9VFYE§59-!Fg1L6t')).toBe(true);
  });

  it('테스트·번역 파일은 이름 기반 시크릿만 건너뛰고 실제 키 형식은 계속 탐지한다', () => {
    const token = ['gh', 'p_', 'B'.repeat(36)].join('');
    const code = `const password = 'Fixture-Pass-2024';\nconst auth = '${token}';`;
    const messages = (path: string) => analyzeSource(path, code, 'typescript').findings.map((f) => f.message);
    expect(messages('test/api/login.spec.ts')).toEqual([expect.stringContaining('GitHub')]);
    expect(messages('src/login.ts')).toHaveLength(2);
  });
});

describe('업로드 파일 분류·경로 검증', () => {
  it.each([
    ['src/app.ts', 'typescript'],
    ['web/App.jsx', 'javascript'],
    ['.env', 'text'],
    ['config/.env.production', 'text'],
    ['deploy/values.yml', 'text'],
    ['site/index.html', 'html'],
    ['legacy/page.htm', 'html'],
    ['views/app/products.ejs', 'html'],
    ['views/profile.hbs', 'html'],
    ['views/post.pug', 'html'],
    ['views/comment.njk', 'html'],
  ])('%s → %s', (path, language) => {
    expect(classifyFile(path).language).toBe(language);
  });

  it.each([
    'node_modules/lodash/index.js',
    'dist/bundle.js',
    'public/app.min.js',
    'yarn.lock', // package-lock.json 은 의존성 점검용으로 읽는다
    'logo.png',
  ])('%s 는 분석에서 제외한다', (path) => {
    const result = classifyFile(path);
    expect(result.language).toBeNull();
    expect(result.skipReason).toBeTruthy();
  });

  it.each([
    ['./src/a.js', 'src/a.js'],
    ['src\\routes\\a.js', 'src/routes/a.js'],
    ['/abs/a.js', 'abs/a.js'],
  ])('%s → %s', (raw, normalized) => {
    expect(normalizeUploadPath(raw)).toBe(normalized);
  });

  it.each([
    '../etc/passwd',
    'src/../../x.js',
    'C:/Windows/win.ini',
    'a//b.js',
    'bad\u0000.js',
    '',
  ])('"%s" 는 거부한다', (raw) => {
    expect(normalizeUploadPath(raw)).toBeNull();
  });
});

describe('보안 점수', () => {
  it('100 − (C×10 + H×5 + M×2 + L×0.5) 를 반올림한다', () => {
    expect(computeScore({ critical: 1, high: 2, medium: 3, low: 1 })).toBe(74);
    expect(computeScore({ critical: 0, high: 0, medium: 0, low: 0 })).toBe(100);
  });

  it('최저 0점', () => {
    expect(computeScore({ critical: 20, high: 0, medium: 0, low: 0 })).toBe(0);
  });
});
