/**
 * 외부 검증 세트: 공개 취약 프로젝트의 "알려진 취약점" 정답과 탐지 결과 판정 기록.
 * 정답은 각 프로젝트가 스스로 밝힌 것만 쓴다 (출처를 source 에 남김).
 * - Juice Shop: 소스의 `vuln-code-snippet vuln-line` 표시, data/static/challenges.yml 의 챌린지
 * - NodeGoat: app/views/tutorial/*.html 의 OWASP Top 10 해설
 */
import type { RuleCode } from '../../src/scanner/rules.js';

export interface ExternalProject {
  name: string;
  repo: string;
  commit: string;
}

export const PROJECTS: ExternalProject[] = [
  {
    name: 'juice-shop',
    repo: 'https://github.com/juice-shop/juice-shop.git',
    commit: 'e39a3bdb8c61295c31fa4e0a03485e68a8ca12a4',
  },
  {
    name: 'nodegoat',
    repo: 'https://github.com/OWASP/NodeGoat.git',
    commit: 'c5cb68a7084e4ae7dcc60e6a98768720a81841e8',
  },
  { name: 'dvna', repo: 'https://github.com/appsecco/dvna.git', commit: '9ba473add536f66ac9007966acb2a775dd31277a' },
];

/** 처음 측정 때 정한 알려진 취약점 (규칙 12종 범위, Recall 분모) */
export interface KnownVuln {
  id: string;
  project: string;
  rule: RuleCode;
  path: string;
  line: number;
  source: string;
  note: string;
}

/** 탐지 위치가 정답 줄에서 이만큼 떨어져 있어도 같은 취약점으로 본다. */
export const LINE_WINDOW = 3;

export const KNOWN_VULNS: KnownVuln[] = [
  {
    id: 'JS-SQLI-LOGIN',
    project: 'juice-shop',
    rule: 'VS-SQLI',
    path: 'routes/login.ts',
    line: 34,
    source: 'vuln-line loginAdminChallenge',
    note: '로그인 SQL 에 req.body.email 결합',
  },
  {
    id: 'JS-SQLI-SEARCH',
    project: 'juice-shop',
    rule: 'VS-SQLI',
    path: 'routes/search.ts',
    line: 23,
    source: 'vuln-line unionSqlInjectionChallenge',
    note: '검색 SQL 에 검색어 결합',
  },
  {
    id: 'JS-XSS-LOCAL',
    project: 'juice-shop',
    rule: 'VS-XSS',
    path: 'frontend/src/app/search-result/search-result.component.ts',
    line: 146,
    source: 'vuln-line localXssChallenge',
    note: 'Angular bypassSecurityTrustHtml(검색어)',
  },
  {
    id: 'JS-XSS-RESTFUL',
    project: 'juice-shop',
    rule: 'VS-XSS',
    path: 'frontend/src/app/search-result/search-result.component.ts',
    line: 113,
    source: 'vuln-line restfulXssChallenge',
    note: 'Angular bypassSecurityTrustHtml(상품 설명)',
  },
  {
    id: 'JS-REDIRECT',
    project: 'juice-shop',
    rule: 'VS-REDIRECT',
    path: 'routes/redirect.ts',
    line: 18,
    source: 'vuln-line redirectChallenge (허용 목록 includes 우회)',
    note: '구조 분해한 ({ query }) 의 query.to 로 리다이렉트',
  },
  {
    id: 'JS-SSRF',
    project: 'juice-shop',
    rule: 'VS-SSRF',
    path: 'routes/profileImageUrlUpload.ts',
    line: 24,
    source: 'challenges.yml ssrfChallenge',
    note: '프로필 이미지 URL 로 서버가 요청',
  },
  {
    id: 'JS-EVAL-SSTI',
    project: 'juice-shop',
    rule: 'VS-EVAL',
    path: 'routes/userProfile.ts',
    line: 65,
    source: 'challenges.yml sstiChallenge',
    note: '사용자 이름 속 #{…} 를 eval',
  },
  {
    id: 'JS-EVAL-RCE',
    project: 'juice-shop',
    rule: 'VS-EVAL',
    path: 'routes/b2bOrder.ts',
    line: 23,
    source: 'challenges.yml rceChallenge',
    note: 'vm 샌드박스 안 safeEval(사용자 입력)',
  },
  {
    id: 'JS-CRYPTO-MD5',
    project: 'juice-shop',
    rule: 'VS-CRYPTO',
    path: 'lib/insecurity.ts',
    line: 41,
    source: 'challenges.yml weirdCryptoChallenge',
    note: '비밀번호 해시에 MD5',
  },
  {
    id: 'JS-SECRET-IAC-KEY',
    project: 'juice-shop',
    rule: 'VS-SECRET',
    path: 'terraform/networking.tf',
    line: 171,
    source: 'vuln-code-snippet iacLeakedKeyChallenge',
    note: 'Terraform 에 RSA 개인 키',
  },
  {
    id: 'JS-SECRET-TEST-CRED',
    project: 'juice-shop',
    rule: 'VS-SECRET',
    path: 'frontend/src/app/login/login.component.ts',
    line: 69,
    source: 'challenges.yml exposedCredentialsChallenge',
    note: '클라이언트 코드에 유효한 테스트 계정 비밀번호',
  },
  {
    id: 'JS-JWT-ALG',
    project: 'juice-shop',
    rule: 'VS-JWT',
    path: 'lib/insecurity.ts',
    line: 52,
    source: 'challenges.yml jwtForgedChallenge·jwtUnsignedChallenge',
    note: '알고리즘을 고정하지 않은 JWT 검증 (none·RS/HS 혼동)',
  },
  {
    id: 'NG-EVAL',
    project: 'nodegoat',
    rule: 'VS-EVAL',
    path: 'app/routes/contributions.js',
    line: 32,
    source: 'tutorial a1.html Server-Side JS Injection',
    note: 'eval(req.body.preTax)',
  },
  {
    id: 'NG-REDIRECT',
    project: 'nodegoat',
    rule: 'VS-REDIRECT',
    path: 'app/routes/index.js',
    line: 72,
    source: 'tutorial a10.html',
    note: 'res.redirect(req.query.url)',
  },
  {
    id: 'NG-SSRF',
    project: 'nodegoat',
    rule: 'VS-SSRF',
    path: 'app/routes/research.js',
    line: 16,
    source: 'tutorial ssrf.html',
    note: 'needle.get(req.query.url + symbol)',
  },
  {
    id: 'NG-XSS-AUTOESCAPE',
    project: 'nodegoat',
    rule: 'VS-XSS',
    path: 'server.js',
    line: 137,
    source: 'tutorial a3.html',
    note: '템플릿 엔진(swig) autoescape: false',
  },
  {
    id: 'NG-SECRET-COOKIE',
    project: 'nodegoat',
    rule: 'VS-SECRET',
    path: 'config/env/all.js',
    line: 8,
    source: 'tutorial a5.html',
    note: '세션 쿠키 서명 키 하드코딩',
  },
];

/**
 * VS-NOSQL 규칙을 추가하며 범위에 들어온 알려진 취약점.
 * 처음 정답 17건과 따로 세어 개선 전·후 비교가 섞이지 않게 한다.
 */
export const NOSQL_VULNS: KnownVuln[] = [
  {
    id: 'JS-NOSQL-REVIEWS',
    project: 'juice-shop',
    rule: 'VS-NOSQL',
    path: 'routes/updateProductReviews.ts',
    line: 18,
    source: 'vuln-line noSqlReviewsChallenge',
    note: '연산자 주입 (MongoDB update 조건에 req.body.id)',
  },
  {
    id: 'JS-NOSQL-ORDERS',
    project: 'juice-shop',
    rule: 'VS-NOSQL',
    path: 'routes/trackOrder.ts',
    line: 18,
    source: 'challenges.yml noSqlOrdersChallenge',
    note: "$where 에 주문 ID 결합 (' || true || ')",
  },
  {
    id: 'JS-NOSQL-SLEEP',
    project: 'juice-shop',
    rule: 'VS-NOSQL',
    path: 'routes/showProductReviews.ts',
    line: 36,
    source: 'challenges.yml noSqlCommandChallenge',
    note: '$where 에 상품 ID 결합 (sleep 으로 서버 지연)',
  },
  {
    id: 'NG-NOSQL-WHERE',
    project: 'nodegoat',
    rule: 'VS-NOSQL',
    path: 'app/data/allocations-dao.js',
    line: 78,
    source: 'tutorial a1.html',
    note: '$where 에 threshold 결합 (routes/allocations.js 에서 전달)',
  },
];

/** DVNA (docs/solution/*.md 공식 해설) 를 세 번째 프로젝트로 추가하며 정한 정답 */
export const DVNA_VULNS: KnownVuln[] = [
  {
    id: 'DV-SQLI',
    project: 'dvna',
    rule: 'VS-SQLI',
    path: 'core/appHandler.js',
    line: 10,
    source: 'docs/solution/a1-injection.md',
    note: '사용자 검색 SQL 에 req.body.login 결합',
  },
  {
    id: 'DV-CMDI',
    project: 'dvna',
    rule: 'VS-CMDI',
    path: 'core/appHandler.js',
    line: 39,
    source: 'docs/solution/a1-injection.md',
    note: "exec('ping -c 2 ' + req.body.address)",
  },
  {
    id: 'DV-SECRET-SESSION',
    project: 'dvna',
    rule: 'VS-SECRET',
    path: 'server.js',
    line: 24,
    source: 'docs/solution/a2-broken-auth.md',
    note: "세션 서명 키 'keyboard cat' (예제에 널리 퍼진 값)",
  },
  {
    id: 'DV-CRYPTO-RESET',
    project: 'dvna',
    rule: 'VS-CRYPTO',
    path: 'core/authHandler.js',
    line: 49,
    source: 'docs/solution/a2-broken-auth.md',
    note: '비밀번호 재설정 토큰 = md5(아이디) (예측 가능)',
  },
  {
    id: 'DV-XSS-REFLECTED',
    project: 'dvna',
    rule: 'VS-XSS',
    path: 'views/app/products.ejs',
    line: 20,
    source: 'docs/solution/a7-xss.md',
    note: 'EJS <%- 검색어 %> 이스케이프 없이 출력',
  },
  {
    id: 'DV-XSS-STORED',
    project: 'dvna',
    rule: 'VS-XSS',
    path: 'views/app/products.ejs',
    line: 50,
    source: 'docs/solution/a7-xss.md',
    note: 'EJS <%- 상품 이름 %> 이스케이프 없이 출력',
  },
  {
    id: 'DV-XSS-DOM',
    project: 'dvna',
    rule: 'VS-XSS',
    path: 'views/app/adminusers.ejs',
    line: 41,
    source: 'docs/solution/a7-xss.md',
    note: 'API 로 받은 사용자 이름을 innerHTML 로 출력',
  },
  {
    id: 'DV-DESER',
    project: 'dvna',
    rule: 'VS-DESER',
    path: 'core/appHandler.js',
    line: 218,
    source: 'docs/solution/a8-insecure-deserialization.md',
    note: 'node-serialize unserialize(업로드 파일)',
  },
  {
    id: 'DV-EVAL-MATHJS',
    project: 'dvna',
    rule: 'VS-EVAL',
    path: 'core/appHandler.js',
    line: 197,
    source: 'docs/solution/a9-using-components-with-known-vulnerability.md',
    note: 'mathjs.eval(req.body.eqn) (구버전 mathjs RCE)',
  },
  {
    id: 'DV-REDIRECT',
    project: 'dvna',
    rule: 'VS-REDIRECT',
    path: 'core/appHandler.js',
    line: 188,
    source: 'docs/solution/ax-unvalidated-redirects-and-forwards.md',
    note: 'res.redirect(req.query.url)',
  },
];

/** Recall 집계 묶음: 측정 시점마다 정답을 따로 세어 개선 전·후 비교가 섞이지 않게 한다. */
export const VULN_GROUPS: Array<{ name: string; vulns: KnownVuln[] }> = [
  { name: '처음 정답(규칙 12종 범위)', vulns: KNOWN_VULNS },
  { name: 'VS-NOSQL 추가분', vulns: NOSQL_VULNS },
  { name: 'DVNA 추가분', vulns: DVNA_VULNS },
  {
    name: 'VS-XXE 추가분',
    vulns: [
      {
        id: 'DV-XXE',
        project: 'dvna',
        rule: 'VS-XXE',
        path: 'core/appHandler.js',
        line: 235,
        source: 'docs/solution/a4-xxe.md',
        note: 'libxmljs parseXmlString(업로드 파일, { noent: true })',
      },
    ],
  },
];

/** 규칙 범위 밖이라 Recall 에는 넣지 않고 범위 공백으로만 보고하는 취약점 (현재 없음) */
export const OUT_OF_SCOPE: Array<Omit<KnownVuln, 'rule'>> = [];

/** 정답 목록에 없는 탐지의 판정 (Precision 계산용). path 는 정확한 경로 또는 정규식 */
export interface Triage {
  project: string;
  rule: RuleCode;
  path: string | RegExp;
  /**
   * 그 줄의 탐지에만 적용한다. 정답 줄 근처라 창(±LINE_WINDOW)에 걸려 같은 취약점으로 셀 뻔한 다른 탐지를 가를 때만 쓰며,
   * 정답 목록보다 먼저 본다 (고정 커밋이라 줄이 바뀌지 않는다).
   */
  line?: number;
  verdict: 'TP' | 'FP';
  reason: string;
}

const TEST_FILES = /(^|\/)(test|tests|__tests__|cypress|e2e)\/|\.(spec|test)\.[cm]?[jt]sx?$/;

export const TRIAGE: Triage[] = [
  // Juice Shop: 정답 외 실제 취약
  ...[
    'dbSchemaChallenge_1.ts',
    'dbSchemaChallenge_3.ts',
    'unionSqlInjectionChallenge_1.ts',
    'unionSqlInjectionChallenge_3.ts',
  ].map(
    (file): Triage => ({
      project: 'juice-shop',
      rule: 'VS-SQLI',
      path: `data/static/codefixes/${file}`,
      verdict: 'TP',
      reason: 'Juice Shop 이 오답으로 둔 수정안 (여전히 취약)',
    }),
  ),
  // 2026-11-25 정정 (TP → FP): AI 판정 단계 측정에서 REJECTED 된 TP 를 코드와 다시 대조해 보니 기록이 틀렸다.
  // readFixes(key) 는 codefixes 폴더의 실제 파일명 중 `${key}_` 로 시작하는 것만, retrieveCodeSnippet(key) 는
  // 등록된 챌린지 Map 의 키만 돌려주고 없으면 404 로 끝낸다. 파일명·키에는 '/' 가 없어 '../' 가 든 key 는 싱크에 닿지 못한다.
  {
    project: 'juice-shop',
    rule: 'VS-PATH',
    path: /^routes\/vulnCode(Fixes|Snippet)\.ts$/,
    verdict: 'FP',
    reason: '등록된 키만 통과시킨 뒤 경로에 사용 (readFixes·retrieveCodeSnippet 이 허용 목록 역할)',
  },
  { project: 'juice-shop', rule: 'VS-CORS', path: 'server.ts', verdict: 'TP', reason: 'cors() 로 모든 출처 허용' },
  {
    project: 'juice-shop',
    rule: 'VS-XSS',
    path: /^data\/static\/codefixes\/(localXss|restfulXss|xssBonus)Challenge_\d\.ts$/,
    verdict: 'TP',
    reason: 'Juice Shop 이 오답으로 둔 수정안 (다른 bypassSecurityTrust* 로 바꿔도 여전히 취약)',
  },
  {
    project: 'juice-shop',
    rule: 'VS-XSS',
    path: /^frontend\/src\/app\/(about|administration|last-login-ip|track-result)\/[\w-]+\.component\.ts$/,
    verdict: 'TP',
    reason: '저장·헤더·반사형 XSS 챌린지 지점 (사용자 데이터를 bypassSecurityTrustHtml)',
  },
  {
    project: 'juice-shop',
    rule: 'VS-JWT',
    path: 'lib/insecurity.ts',
    verdict: 'TP',
    reason: '공개 키 검증에 알고리즘 미고정 (알고리즘 혼동)',
  },
  {
    project: 'juice-shop',
    rule: 'VS-NOSQL',
    path: /^data\/static\/codefixes\/(forgedReviewChallenge_\d(_correct)?|noSqlReviewsChallenge_[12])\.ts$/,
    verdict: 'TP',
    reason: 'typeof 검사 없이 req.body.id 를 조건에 사용 (NoSQL 오답 수정안·다른 챌린지 수정안)',
  },
  {
    project: 'juice-shop',
    rule: 'VS-NOSQL',
    path: 'routes/likeProductReviews.ts',
    verdict: 'TP',
    reason: 'req.body.id 를 조건에 그대로 사용 (연산자 객체로 다른 리뷰 조회·좋아요)',
  },
  // Juice Shop: 오탐
  {
    project: 'juice-shop',
    rule: 'VS-XSS',
    path: 'frontend/src/app/data-export/data-export.component.ts',
    verdict: 'FP',
    reason: '서버가 만든 캡차 이미지(SVG)',
  },
  {
    project: 'juice-shop',
    rule: 'VS-XSS',
    path: 'frontend/src/app/score-board/score-board.component.ts',
    verdict: 'FP',
    reason: '앱이 정의한 챌린지 설명 문구',
  },
  {
    project: 'juice-shop',
    rule: 'VS-PATH',
    path: /^routes\/(keyServer|logfileServer|quarantineServer)\.ts$/,
    verdict: 'FP',
    reason: "includes('/') 검사로 하위 폴더 이동을 막은 뒤 사용",
  },
  {
    project: 'juice-shop',
    rule: 'VS-XSS',
    path: 'frontend/src/assets/private/three.js',
    verdict: 'FP',
    reason: '번들된 외부 라이브러리 내부 코드',
  },
  {
    project: 'juice-shop',
    rule: 'VS-XSS',
    path: 'frontend/src/hacking-instructor/index.ts',
    verdict: 'FP',
    reason: '개발자가 쓴 정적 힌트 문구를 출력',
  },
  {
    project: 'juice-shop',
    rule: 'VS-JWT',
    path: 'routes/authenticatedUsers.ts',
    verdict: 'FP',
    reason: '표시용 iat 조회, 인증에 쓰지 않음',
  },
  { project: 'juice-shop', rule: 'VS-JWT', path: 'routes/verify.ts', verdict: 'FP', reason: '챌린지 판정 코드' },
  {
    project: 'juice-shop',
    rule: 'VS-EVAL',
    path: 'routes/captcha.ts',
    verdict: 'FP',
    reason: '난수·고정 연산자로 만든 식',
  },
  {
    project: 'juice-shop',
    rule: 'VS-PATH',
    path: 'routes/profileImageUrlUpload.ts',
    verdict: 'FP',
    reason: '확장자를 허용 목록 조건식으로 검사한 값',
  },
  {
    project: 'juice-shop',
    rule: 'VS-CRYPTO',
    path: 'scripts/package.mjs',
    verdict: 'FP',
    reason: '배포 파일 체크섬 용도의 MD5',
  },
  {
    project: 'juice-shop',
    rule: 'VS-PATH',
    path: 'server.ts',
    verdict: 'FP',
    reason: 'startsWith 로 기준 폴더 밖 경로를 막은 뒤 사용',
  },
  { project: 'juice-shop', rule: 'VS-EVAL', path: TEST_FILES, verdict: 'FP', reason: '테스트 코드' },
  // Juice Shop: 시크릿
  { project: 'juice-shop', rule: 'VS-SECRET', path: TEST_FILES, verdict: 'FP', reason: '테스트 코드의 예시 계정' },
  {
    project: 'juice-shop',
    rule: 'VS-SECRET',
    path: /^frontend\/src\/assets\/i18n\//,
    verdict: 'FP',
    reason: '번역 문구 (비밀번호 입력란 라벨)',
  },
  {
    project: 'juice-shop',
    rule: 'VS-SECRET',
    path: 'data/static/users.yml',
    verdict: 'TP',
    reason: '시드 사용자 비밀번호 평문',
  },
  {
    project: 'juice-shop',
    rule: 'VS-SECRET',
    path: 'routes/login.ts',
    verdict: 'TP',
    reason: '실제 계정 비밀번호를 비교문에 하드코딩',
  },
  {
    project: 'juice-shop',
    rule: 'VS-SECRET',
    path: /^(infrastructure\/terraform\/networking\.tf|lib\/insecurity\.ts)$/,
    verdict: 'TP',
    reason: 'RSA 개인 키·HMAC 키 하드코딩',
  },
  // 2026-11-25 정정 (TP → FP): 위 기록이 codefixes 의 수정안 .tf 까지 정규식으로 묶고 있었는데,
  // 이 파일의 탐지(170행)는 리터럴이 아니라 변수 참조다. 변수 참조를 시크릿으로 보는 정적 오탐 자체는 README 향후 과제.
  {
    project: 'juice-shop',
    rule: 'VS-SECRET',
    path: 'data/static/codefixes/iacLeakedKeyChallenge_1.tf',
    verdict: 'FP',
    reason: 'private_key = var.tls_private_key (변수 참조, 값 하드코딩 아님)',
  },
  {
    project: 'juice-shop',
    rule: 'VS-SECRET',
    path: 'server.ts',
    verdict: 'TP',
    reason: "cookieParser('kekse') 쿠키 서명 키 고정",
  },
  // DVNA
  // 2026-11-25 정정 (TP → FP): 아래 두 줄은 바로 다음 줄의 정답(DV-XSS-DOM 41행·DV-XSS-STORED 50행) 창(±3)에 걸려 TP 로 셌지만,
  // 출력하는 값이 DB 가 자동 증가로 매기는 정수 id 라 스크립트를 넣을 수 없다. 이름·상품 정보를 출력하는 다음 줄들이 실제 취약점이다.
  {
    project: 'dvna',
    rule: 'VS-XSS',
    path: 'views/app/adminusers.ejs',
    line: 40,
    verdict: 'FP',
    reason: 'innerHTML 에 정수 id 만 출력 (41행 사용자 이름 출력이 실제 취약점)',
  },
  {
    project: 'dvna',
    rule: 'VS-XSS',
    path: 'views/app/products.ejs',
    line: 49,
    verdict: 'FP',
    reason: '<%- %> 로 정수 id 만 출력 (50행 상품 이름 출력이 실제 취약점)',
  },
  {
    project: 'dvna',
    rule: 'VS-CRYPTO',
    path: 'core/authHandler.js',
    verdict: 'TP',
    reason: '비밀번호 재설정 토큰 md5(아이디) 비교 (POST 처리 쪽)',
  },
  // NodeGoat
  {
    project: 'nodegoat',
    rule: 'VS-EVAL',
    path: 'app/routes/contributions.js',
    verdict: 'TP',
    reason: 'eval(req.body.*) 나머지 2곳',
  },
  { project: 'nodegoat', rule: 'VS-CMDI', path: 'Gruntfile.js', verdict: 'FP', reason: '빌드 스크립트, 개발자 설정값' },
  {
    project: 'nodegoat',
    rule: 'VS-SECRET',
    path: /^(artifacts\/db-reset\.js|config\/env\/\w+\.js)$/,
    verdict: 'TP',
    reason: '시드 계정 비밀번호·API 키 하드코딩',
  },
  { project: 'nodegoat', rule: 'VS-SECRET', path: TEST_FILES, verdict: 'FP', reason: '테스트 코드의 예시 계정' },
];
