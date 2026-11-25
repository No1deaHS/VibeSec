/**
 * 탐지 정확도 벤치마크 데이터셋: 규칙 12종 × (취약 5 + 안전 5) = 120 케이스
 * + 실제 프로젝트에서 놓쳤던 HTML 인라인 스크립트 XSS 사례 (취약 2 + 안전 2)
 * + HTML 이벤트 속성·javascript: URL·링크 주소 대입 XSS 사례 (취약 4 + 안전 4)
 * + 외부 검증(Juice Shop·NodeGoat)에서 드러난 유형 (취약 8 + 안전 9)
 * + VS-NOSQL (취약 5 + 안전 6), 경로 검증 (취약 2 + 안전 3), 샌드박스 eval (취약 2 + 안전 2)
 * + DVNA 에서 드러난 유형: EJS 출력·서명 키 고정·mathjs.eval (취약 4 + 안전 3)
 * + VS-XXE (취약 5 + 안전 5), Handlebars·Pug·Nunjucks 원문 출력 (취약 3 + 안전 2), 상수식 eval (안전 1)
 * + 바이브 코딩 스택: VS-CLIENT-SECRET (취약 6 + 안전 6), VS-OPEN-ACCESS (취약 7 + 안전 6)
 * + Next.js Route Handler 본문(await req.json()·formData()·text()) 을 입력으로 쓰는 SSRF·SQLI·PATH·NOSQL (취약 5 + 안전 5)
 * + URL 검증처럼 보이지만 허용 목록이 아닌 검사(isString·isValidUrl·요청이 보낸 목록)와 고정 목록 검사 함수 (취약 3 + 안전 1)
 * + 같은 기준을 경로·리다이렉트에도: 형식만 보는 함수·요청이 보낸 목록, 함수 안에서 바뀌는 목록,
 *   뜻이 반대인 이름(isDisallowedHost), NextResponse.redirect(url, 303)·new URL(값, req.url) (취약 7 + 안전 5)
 * + 후속: new URL(고정 경로, 사용자 입력), 변수에 담지 않은 요청 값 검사, 우회되는 모양 검사(/\evil.com)와 출처 비교,
 *   Response.redirect·next/navigation redirect() (취약 7 + 안전 6)
 * + 리다이렉트 if 문 검증(다른 모듈의 검사 함수는 이름만으로 믿지 않음), Next.js 입력 출처(page searchParams·서버 액션 인자),
 *   검사 뒤 재대입 (취약 8 + 안전 4)
 * + 이름 기반 검사 함수는 같은 파일 정의만 믿음(가져온 함수 취약 2·같은 파일 함수 선언 안전 1),
 *   Next.js 동적 경로 params(page·layout·route, 취약 4 + 안전 1)
 *   = 276 케이스.
 * - 취약(vulnerable): 해당 규칙이 반드시 탐지해야 하는 코드 (놓치면 FN)
 * - 안전(safe): 같은 API 를 안전하게 쓴 코드 (탐지하면 FP)
 * 실제 서비스 키처럼 보이는 문자열은 저장소 시크릿 스캐너에 걸리지 않도록 조각을 이어 만든다.
 */
import type { RuleCode } from '../scanner/rules.js';

export interface BenchmarkCase {
  id: string;
  rule: RuleCode;
  expected: 'vulnerable' | 'safe';
  path: string;
  code: string;
}

// 형식만 맞춘 가짜 토큰 (실제 키 아님)
const FAKE_GITHUB_TOKEN = ['gh', 'p_', 'R7kq2VxW9mN4pL8sT3yB6cF1dH5jK0aZ2eG4'].join('');
const FAKE_AWS_KEY_ID = ['AK', 'IA', 'Z7Q4XWERT2PLMN8B'].join('');
const FAKE_STRIPE_KEY = ['sk', '_live_', '4eC39HqLyjWDarjtT1zdp7dc'].join('');
const FAKE_DB_PASSWORD = ['S3cr', 'etPass99'].join('');

const v = (rule: RuleCode, n: number, path: string, code: string): BenchmarkCase => ({
  id: `${rule}-V${n}`,
  rule,
  expected: 'vulnerable',
  path,
  code,
});
const s = (rule: RuleCode, n: number, path: string, code: string): BenchmarkCase => ({
  id: `${rule}-S${n}`,
  rule,
  expected: 'safe',
  path,
  code,
});

export const BENCHMARK_CASES: readonly BenchmarkCase[] = [
  // ── VS-SQLI ──────────────────────────────────────────────
  v(
    'VS-SQLI',
    1,
    'routes/users.js',
    `
app.get('/users', async (req, res) => {
  const rows = await pool.query("SELECT * FROM users WHERE name = '" + req.query.name + "'");
  res.json(rows.rows);
});`,
  ),
  v(
    'VS-SQLI',
    2,
    'routes/orders.js',
    `
router.get('/orders/:id', async (req, res) => {
  const result = await db.query(\`SELECT * FROM orders WHERE id = \${req.params.id}\`);
  res.json(result.rows);
});`,
  ),
  v(
    'VS-SQLI',
    3,
    'routes/products.js',
    `
router.get('/products', async (req, res) => {
  let sql = 'SELECT * FROM products WHERE 1=1';
  if (req.query.category) {
    sql += " AND category = '" + req.query.category + "'";
  }
  const [rows] = await connection.execute(sql);
  res.json(rows);
});`,
  ),
  v(
    'VS-SQLI',
    4,
    'api/login.ts',
    `
export async function login(req: Request, res: Response) {
  const users = await prisma.$queryRawUnsafe(\`SELECT * FROM "User" WHERE email = '\${req.body.email}'\`);
  res.json(users);
}`,
  ),
  v(
    'VS-SQLI',
    5,
    'api/posts.ts',
    `
export async function listPosts(req: Request, res: Response) {
  const { sort } = req.query;
  const rows = await db.query(\`SELECT id, title FROM posts ORDER BY \${sort}\`);
  res.json(rows);
}`,
  ),
  s(
    'VS-SQLI',
    1,
    'routes/users.js',
    `
app.get('/users', async (req, res) => {
  const rows = await pool.query('SELECT * FROM users WHERE name = $1', [req.query.name]);
  res.json(rows.rows);
});`,
  ),
  s(
    'VS-SQLI',
    2,
    'routes/orders.js',
    `
router.get('/orders/:id', async (req, res) => {
  const [rows] = await connection.execute('SELECT * FROM orders WHERE id = ? AND owner = ?', [req.params.id, req.user.id]);
  res.json(rows);
});`,
  ),
  s(
    'VS-SQLI',
    3,
    'api/login.ts',
    `
export async function login(req: Request) {
  const email = req.body.email;
  return prisma.$queryRaw\`SELECT * FROM "User" WHERE email = \${email}\`;
}`,
  ),
  s(
    'VS-SQLI',
    4,
    'db/repo.js',
    `
const TABLE = 'users';
async function findUser(id) {
  return db.query(\`SELECT * FROM \${TABLE} WHERE id = $1\`, [id]);
}`,
  ),
  s(
    'VS-SQLI',
    5,
    'routes/logs.js',
    `
router.get('/logs', async (req, res) => {
  const limit = parseInt(req.query.limit, 10) || 50;
  const rows = await db.query(\`SELECT * FROM logs ORDER BY created_at DESC LIMIT \${limit}\`);
  res.json(rows);
});`,
  ),

  // ── VS-NOSQL ─────────────────────────────────────────────
  v(
    'VS-NOSQL',
    1,
    'routes/login.js',
    `
router.post('/login', async (req, res) => {
  const user = await User.findOne({ email: req.body.email, password: req.body.password });
  res.json(user);
});`,
  ),
  v(
    'VS-NOSQL',
    2,
    'routes/users.js',
    `
router.post('/users/find', async (req, res) => {
  const { username } = req.body;
  res.json(await db.collection('users').findOne({ username }));
});`,
  ),
  v(
    'VS-NOSQL',
    3,
    'routes/reviews.ts',
    `
export const update = ({ body }: Request, res: Response) =>
  reviews.updateMany({ _id: body.id }, { $set: { message: body.message } }).then((r) => res.json(r));`,
  ),
  v(
    'VS-NOSQL',
    4,
    'routes/track.ts',
    `
export const track = (req: Request, res: Response) =>
  orders.find({ $where: \`this.orderId === '\${req.params.id}'\` }).then((o) => res.json(o));`,
  ),
  v(
    'VS-NOSQL',
    5,
    'data/allocations-dao.js',
    `
function getByThreshold(userId, threshold, callback) {
  allocations.find({ $where: \`this.userId == \${parseInt(userId, 10)} && this.stocks > '\${threshold}'\` }).toArray(callback);
}`,
  ),
  s(
    'VS-NOSQL',
    1,
    'routes/login.js',
    `
router.post('/login', async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email) });
  res.json(user && (await bcrypt.compare(String(req.body.password), user.hash)));
});`,
  ),
  s(
    'VS-NOSQL',
    2,
    'routes/users.js',
    `
router.post('/users/find', async (req, res) => {
  const { username } = UserQuery.parse(req.body);
  res.json(await db.collection('users').findOne({ username }));
});`,
  ),
  s(
    'VS-NOSQL',
    3,
    'routes/basket.ts',
    `
export const find = (req: Request, res: Response) =>
  BasketModel.findOne({ where: { id: req.body.id, UserId: req.body.userId } }).then((b) => res.json(b));`,
  ),
  s(
    'VS-NOSQL',
    4,
    'routes/orders.ts',
    `
export const deliver = (req: Request, res: Response) =>
  orders.update({ _id: req.params.id }, { $set: { delivered: true } }).then(() => res.end());`,
  ),
  s(
    'VS-NOSQL',
    5,
    'data/allocations-dao.js',
    `
function getByThreshold(userId, threshold, callback) {
  const parsed = parseInt(threshold, 10);
  allocations.find({ $where: \`this.userId == \${parseInt(userId, 10)} && this.stocks > \${parsed}\` }).toArray(callback);
}`,
  ),

  s(
    'VS-NOSQL',
    6,
    'routes/updateProductReviews.ts',
    `
export const updateProductReviews = () => (req: Request, res: Response) => {
  if (typeof req.body.id !== 'string') {
    res.status(400).send();
    return;
  }
  db.reviewsCollection.update({ _id: req.body.id }, { $set: { message: req.body.message } }).then((r) => res.json(r));
};`,
  ),

  // ── VS-CMDI ──────────────────────────────────────────────
  v(
    'VS-CMDI',
    1,
    'routes/ping.js',
    `
const { exec } = require('child_process');
app.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host, (err, stdout) => res.send(stdout));
});`,
  ),
  v(
    'VS-CMDI',
    2,
    'routes/git.js',
    `
import * as child_process from 'node:child_process';
export function log(req, res) {
  const out = child_process.execSync(\`git log --oneline \${req.body.branch}\`);
  res.send(out.toString());
}`,
  ),
  v(
    'VS-CMDI',
    3,
    'routes/run.js',
    `
const { spawn } = require('child_process');
app.post('/run', (req, res) => {
  const proc = spawn('sh', ['-c', req.body.cmd]);
  proc.stdout.pipe(res);
});`,
  ),
  v(
    'VS-CMDI',
    4,
    'routes/tool.js',
    `
const { spawn } = require('child_process');
app.get('/version', (req, res) => {
  const proc = spawn(req.query.tool, ['--version']);
  proc.stdout.pipe(res);
});`,
  ),
  v(
    'VS-CMDI',
    5,
    'scripts/cleanup.js',
    `
const shell = require('shelljs');
app.delete('/cache/:dir', (req, res) => {
  shell.exec('rm -rf /tmp/cache/' + req.params.dir);
  res.sendStatus(204);
});`,
  ),
  s(
    'VS-CMDI',
    1,
    'routes/ping.js',
    `
const { execFile } = require('child_process');
app.get('/ping', (req, res) => {
  execFile('ping', ['-c', '1', req.query.host], (err, stdout) => res.send(stdout));
});`,
  ),
  s(
    'VS-CMDI',
    2,
    'scripts/status.js',
    `
const { exec } = require('child_process');
exec('git status --short', (err, stdout) => console.log(stdout));`,
  ),
  s(
    'VS-CMDI',
    3,
    'scripts/list.js',
    `
const { spawn } = require('child_process');
function list(dir) {
  return spawn('ls', ['-la', dir], { shell: false });
}`,
  ),
  s(
    'VS-CMDI',
    4,
    'routes/page.js',
    `
app.get('/items', (req, res) => {
  const match = /(\\d+)/.exec(req.query.page);
  res.json({ page: match ? Number(match[1]) : 1 });
});`,
  ),
  s(
    'VS-CMDI',
    5,
    'scripts/build.js',
    `
const { execSync } = require('child_process');
const SCRIPT_NAME = 'build';
execSync(\`npm run \${SCRIPT_NAME}\`, { stdio: 'inherit' });`,
  ),

  // ── VS-XSS ───────────────────────────────────────────────
  v(
    'VS-XSS',
    1,
    'routes/hello.js',
    `
app.get('/hello', (req, res) => {
  res.send('<p>Hello ' + req.query.name + '</p>');
});`,
  ),
  v(
    'VS-XSS',
    2,
    'routes/comments.js',
    `
app.post('/preview', (req, res) => {
  res.status(200).send(\`<div class="comment">\${req.body.comment}</div>\`);
});`,
  ),
  v(
    'VS-XSS',
    3,
    'public/message.js',
    `
const params = new URLSearchParams(window.location.search);
document.getElementById('msg').innerHTML = params.get('msg');`,
  ),
  v(
    'VS-XSS',
    4,
    'components/Bio.jsx',
    `
export function Bio({ html }) {
  return <div className="bio" dangerouslySetInnerHTML={{ __html: html }} />;
}`,
  ),
  v(
    'VS-XSS',
    5,
    'public/tracker.js',
    `
document.write('<img src="/pixel?ref=' + location.hash.slice(1) + '">');`,
  ),
  s(
    'VS-XSS',
    1,
    'routes/hello.js',
    `
app.get('/hello', (req, res) => {
  res.json({ greeting: 'Hello', name: req.query.name });
});`,
  ),
  s(
    'VS-XSS',
    2,
    'public/message.js',
    `
const params = new URLSearchParams(window.location.search);
document.getElementById('msg').textContent = params.get('msg');`,
  ),
  s(
    'VS-XSS',
    3,
    'components/Bio.jsx',
    `
import DOMPurify from 'dompurify';
export function Bio({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}`,
  ),
  s(
    'VS-XSS',
    4,
    'routes/hello.js',
    `
const escapeHtml = require('escape-html');
app.get('/hello', (req, res) => {
  res.send('<p>Hello ' + escapeHtml(req.query.name) + '</p>');
});`,
  ),
  s(
    'VS-XSS',
    5,
    'routes/profile.js',
    `
app.get('/profile', (req, res) => {
  res.render('profile', { name: req.query.name });
});`,
  ),

  // 실제 프로젝트에서 놓쳤던 사례: HTML 인라인 <script> 의 속성 값 탈출 XSS (HTML 지원 회귀 테스트)
  v(
    'VS-XSS',
    6,
    'site/post.html',
    `
<article id="post"></article>
<script type="module">
  const snap = await getDoc(doc(db, "posts", postId));
  const post = snap.data();
  document.getElementById("post").innerHTML = \`
    <h2>\${post.title}</h2>
    <img src="\${post.imageUrl}" alt="첨부 이미지">\`;
</script>`,
  ),
  v(
    'VS-XSS',
    7,
    'site/index.html',
    `
<ul id="notices"></ul>
<script>
  function renderNotices(notices) {
    document.getElementById("notices").innerHTML = notices
      .map((n) => \`<li><a href="post.html?id=\${n.id}">\${n.title}</a></li>\`)
      .join("");
  }
</script>`,
  ),
  s(
    'VS-XSS',
    6,
    'site/post.html',
    `
<article><h2 id="title"></h2><img id="image" alt="첨부 이미지"></article>
<script type="module">
  const post = (await getDoc(doc(db, "posts", postId))).data();
  document.getElementById("title").textContent = post.title;
  const url = new URL(post.imageUrl, location.href);
  if (url.protocol === "https:") document.getElementById("image").src = url.href;
</script>`,
  ),
  s(
    'VS-XSS',
    7,
    'site/index.html',
    `
<script type="application/ld+json">{ "name": "공지", "description": "el.innerHTML = location.hash" }</script>
<script src="js/board.js"></script>
<div id="app"></div>
<script>
  document.getElementById("app").innerHTML = "<p>불러오는 중…</p>";
</script>`,
  ),
  // HTML 이벤트 속성·javascript: URL 과, JS 에서 링크 주소·이벤트 속성에 값을 넣는 경우
  v(
    'VS-XSS',
    8,
    'site/preview.html',
    `
<div id="preview"></div>
<button type="button"
  onclick="track(&quot;preview&quot;); document.getElementById(&quot;preview&quot;).innerHTML = decodeURIComponent(location.hash.slice(1))">
  미리보기
</button>`,
  ),
  v(
    'VS-XSS',
    9,
    'site/share.html',
    `
<nav>
  <a href="javascript:document.write(location.search.slice(1))">공유 미리보기</a>
</nav>`,
  ),
  v(
    'VS-XSS',
    10,
    'site/login.html',
    `
<a id="back">이전 페이지로</a>
<script>
  const next = new URLSearchParams(location.search).get("next");
  document.getElementById("back").href = next;
</script>`,
  ),
  v(
    'VS-XSS',
    11,
    'web/board.js',
    `
export function renderRow(btn, params) {
  const postId = params.get("id");
  btn.setAttribute("onclick", "openPost('" + postId + "')");
}`,
  ),
  s(
    'VS-XSS',
    8,
    'site/menu.html',
    `
<!-- <button onclick="document.write(location.hash)">예전 버튼</button> -->
<a href="javascript:void(0)" onclick="toggleMenu(); return false;">메뉴</a>
<img src="logo.png" onerror="this.src='fallback.png'" alt="">
<form action="/search" onsubmit="return validate(this)"><input name="q"></form>
<div title="a > b" onclick="if (count > 0) refresh()">새로고침</div>`,
  ),
  s(
    'VS-XSS',
    9,
    'site/help.html',
    `
<a href="javascript:history.back()">뒤로</a>
<script>
  const sample = '<a href="javascript:document.write(location.hash)">예시</a>';
  document.getElementById("code").textContent = sample;
</script>`,
  ),
  s(
    'VS-XSS',
    10,
    'site/list.html',
    `
<script>
  const params = new URLSearchParams(location.search);
  document.getElementById("post").href = "post.html?id=" + params.get("id");
  document.getElementById("share").href = location.href;
  const page = Number(params.get("page"));
  document.getElementById("next").href = "?page=" + (page + 1);
</script>`,
  ),
  s(
    'VS-XSS',
    11,
    'web/board.js',
    `
export function renderRow(btn, link, params) {
  btn.setAttribute("onclick", "openMenu()");
  btn.addEventListener("click", () => openPost(params.get("id")));
  link.setAttribute("href", "/posts/" + encodeURIComponent(params.get("id")));
}`,
  ),
  // 외부 검증(Juice Shop·NodeGoat)에서 놓쳤던 유형: Angular 정화 해제, 템플릿 자동 이스케이프 끄기
  v(
    'VS-XSS',
    12,
    'src/app/search/search.component.ts',
    `
export class SearchComponent {
  constructor(private route: ActivatedRoute, private sanitizer: DomSanitizer) {}
  ngOnInit() {
    const q = this.route.snapshot.queryParams.q;
    this.searchValue = this.sanitizer.bypassSecurityTrustHtml(q);
  }
}`,
  ),
  v(
    'VS-XSS',
    13,
    'server.js',
    `
const swig = require('swig');
app.engine('.html', consolidate.swig);
swig.setDefaults({ autoescape: false });`,
  ),
  s(
    'VS-XSS',
    12,
    'src/app/video/video.component.ts',
    `
export class VideoComponent {
  constructor(private sanitizer: DomSanitizer) {}
  embed = this.sanitizer.bypassSecurityTrustResourceUrl('https://www.youtube-nocookie.com/embed/abc123');
  clean(html: string) {
    return this.sanitizer.sanitize(SecurityContext.HTML, html);
  }
}`,
  ),
  s(
    'VS-XSS',
    13,
    'server.js',
    `
const nunjucks = require('nunjucks');
nunjucks.configure('views', { autoescape: true, express: app });`,
  ),

  // EJS 템플릿: <%- %> 는 이스케이프 없이 출력, <script> 안의 템플릿 태그는 지우고 분석
  v(
    'VS-XSS',
    14,
    'views/app/products.ejs',
    `
<%- include('../common/head') %>
<p>검색어: <%- output.searchTerm %></p>`,
  ),
  v(
    'VS-XSS',
    15,
    'views/app/adminusers.ejs',
    `
<table id="users"></table>
<script>
  var api = '<%= baseUrl %>/app/admin/usersapi';
  function render(users) {
    for (var i = 0; i < users.length; i++) {
      var row = document.getElementById("users").insertRow(i);
      row.insertCell(0).innerHTML = users[i].name;
    }
  }
</script>`,
  ),
  // 다른 템플릿 엔진의 원문 출력: Handlebars {{{ }}}, Pug !{}·!=, Nunjucks·swig | safe
  v(
    'VS-XSS',
    16,
    'views/profile.hbs',
    `
<h1>{{user.name}}</h1>
<div class="bio">{{{user.bio}}}</div>`,
  ),
  v(
    'VS-XSS',
    17,
    'views/post.pug',
    `
article
  h1= post.title
  div.content!= post.html
  p 작성자: !{post.author}`,
  ),
  v(
    'VS-XSS',
    18,
    'views/comment.njk',
    `
<ul>{% for c in comments %}<li>{{ c.text | safe }}</li>{% endfor %}</ul>`,
  ),
  s(
    'VS-XSS',
    15,
    'views/layouts/main.hbs',
    `
<html><body>{{> header}}{{{body}}}<footer>{{year}}</footer></body></html>`,
  ),
  s(
    'VS-XSS',
    16,
    'views/post.pug',
    `
article
  h1= post.title
  p 작성자: #{post.author}
  - if (post.likes != 0)
    span= post.likes`,
  ),
  s(
    'VS-XSS',
    14,
    'views/app/products.ejs',
    `
<%- include('../common/head') %>
<p>검색어: <%= output.searchTerm %></p>
<main><%- body %></main>`,
  ),

  // ── VS-SECRET ────────────────────────────────────────────
  v(
    'VS-SECRET',
    1,
    'lib/github.js',
    `
const { Octokit } = require('@octokit/rest');
const octokit = new Octokit({ auth: '${FAKE_GITHUB_TOKEN}' });`,
  ),
  v(
    'VS-SECRET',
    2,
    'lib/s3.ts',
    `
const s3 = new S3Client({
  region: 'ap-northeast-2',
  credentials: { accessKeyId: '${FAKE_AWS_KEY_ID}', secretAccessKey: process.env.AWS_SECRET },
});`,
  ),
  v(
    'VS-SECRET',
    3,
    'config/db.js',
    `
const DB_HOST = 'db.internal';
const DB_PASSWORD = 'Tr0ub4dor&3x!';
module.exports = { host: DB_HOST, password: DB_PASSWORD };`,
  ),
  v(
    'VS-SECRET',
    4,
    'lib/payments.ts',
    `
import Stripe from 'stripe';
export const stripe = new Stripe('${FAKE_STRIPE_KEY}');`,
  ),
  v(
    'VS-SECRET',
    5,
    '.env',
    `
NODE_ENV=production
DATABASE_URL=postgres://admin:${FAKE_DB_PASSWORD}@db.internal:5432/app`,
  ),
  s(
    'VS-SECRET',
    1,
    'lib/github.js',
    `
const { Octokit } = require('@octokit/rest');
const octokit = new Octokit({ auth: process.env.GITHUB_TOKEN });`,
  ),
  s(
    'VS-SECRET',
    2,
    'config/api.js',
    `
// 배포 전에 실제 값으로 교체
const apiKey = 'your-api-key-here';`,
  ),
  s(
    'VS-SECRET',
    3,
    '.env.example',
    `
STRIPE_SECRET_KEY=
DB_PASSWORD=changeme`,
  ),
  s(
    'VS-SECRET',
    4,
    'forms/signup.ts',
    `
const passwordMinLength = 8;
const passwordField = 'password';
export const rules = { passwordMinLength, passwordField };`,
  ),
  s(
    'VS-SECRET',
    5,
    'forms/validate.js',
    `
function validate(password) {
  if (password.length < 8) throw new Error('Password must be at least 8 characters');
  return true;
}`,
  ),

  // 테스트·번역 파일: 예시 계정·화면 문구는 제외하되, 실제 키 형식은 계속 탐지
  v(
    'VS-SECRET',
    6,
    'test/api/github.spec.ts',
    `
const client = new Octokit({ auth: '${FAKE_GITHUB_TOKEN}' });`,
  ),
  s(
    'VS-SECRET',
    6,
    'test/api/login.spec.ts',
    `
it('관리자로 로그인한다', async () => {
  await login({ email: 'admin@juice-sh.op', password: 'admin123!Fixture' });
});`,
  ),
  s(
    'VS-SECRET',
    7,
    'src/assets/i18n/th_TH.json',
    `{
  "MANDATORY_PASSWORD": "กรุณาระบุรหัสผ่าน",
  "LABEL_TWO_FACTOR_AUTH_TOKEN": "2FA-token"
}`,
  ),

  // 서명 키 자리의 고정 문자열: 시크릿처럼 안 보이는 예제 값('keyboard cat')도 위조에 쓰인다
  v(
    'VS-SECRET',
    7,
    'server.js',
    `
const session = require('express-session');
app.use(session({ secret: 'keyboard cat', resave: true, saveUninitialized: true }));`,
  ),
  s(
    'VS-SECRET',
    8,
    'server.js',
    `
const session = require('express-session');
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));`,
  ),

  // ── VS-PATH ──────────────────────────────────────────────
  v(
    'VS-PATH',
    1,
    'routes/files.js',
    `
const path = require('path');
app.get('/files', (req, res) => {
  res.sendFile(path.join(__dirname, 'uploads', req.query.file));
});`,
  ),
  v(
    'VS-PATH',
    2,
    'routes/docs.js',
    `
const fs = require('fs');
app.get('/docs/:name', (req, res) => {
  fs.readFile('./docs/' + req.params.name, 'utf8', (err, data) => res.send(data));
});`,
  ),
  v(
    'VS-PATH',
    3,
    'routes/template.ts',
    `
import { readFile } from 'fs/promises';
export async function render(req, res) {
  const html = await readFile(\`./templates/\${req.body.template}.html\`, 'utf8');
  res.type('html').send(html);
}`,
  ),
  v(
    'VS-PATH',
    4,
    'routes/upload.js',
    `
const fs = require('fs');
const path = require('path');
app.delete('/upload', (req, res) => {
  fs.unlinkSync(path.resolve(UPLOAD_DIR, req.body.filename));
  res.sendStatus(204);
});`,
  ),
  v(
    'VS-PATH',
    5,
    'routes/download.js',
    `
app.get('/download', (req, res) => {
  res.download(req.query.path);
});`,
  ),
  s(
    'VS-PATH',
    1,
    'routes/files.js',
    `
const path = require('path');
app.get('/files/:name', (req, res) => {
  res.sendFile(req.params.name, { root: path.join(__dirname, 'public') });
});`,
  ),
  s(
    'VS-PATH',
    2,
    'routes/files.js',
    `
const fs = require('fs');
const path = require('path');
app.get('/files', (req, res) => {
  fs.readFile(path.join(__dirname, 'uploads', path.basename(req.query.file)), (err, data) => res.send(data));
});`,
  ),
  s(
    'VS-PATH',
    3,
    'config/load.js',
    `
const fs = require('fs');
const path = require('path');
const config = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8'));`,
  ),
  s(
    'VS-PATH',
    4,
    'routes/reports.js',
    `
const fs = require('fs');
const REPORTS = { daily: 'reports/daily.csv', weekly: 'reports/weekly.csv' };
app.get('/reports', (req, res) => {
  const file = REPORTS[req.query.kind];
  if (!file) return res.sendStatus(404);
  fs.createReadStream(file).pipe(res);
});`,
  ),
  s(
    'VS-PATH',
    5,
    'routes/notes.js',
    `
const fs = require('fs');
app.post('/notes', (req, res) => {
  fs.writeFileSync('./data/notes.txt', req.body.content);
  res.sendStatus(201);
});`,
  ),

  // if 문 검증: 정규화한 경로의 startsWith·'/' 포함 차단은 안전, 원본 입력의 startsWith·반대 분기는 취약
  v(
    'VS-PATH',
    6,
    'routes/public.js',
    `
router.get('/public', (req, res) => {
  if (req.query.file.startsWith('public/')) {
    fs.readFile(req.query.file, 'utf8', (err, data) => res.send(data));
  }
});`,
  ),
  v(
    'VS-PATH',
    7,
    'routes/files.js',
    `
router.get('/files/:name', (req, res) => {
  const name = req.params.name;
  if (name.includes('..')) {
    return res.sendFile(path.join(__dirname, 'files', name));
  }
  res.status(404).end();
});`,
  ),
  s(
    'VS-PATH',
    6,
    'routes/keyServer.ts',
    `
export const serveKeyFiles = () => ({ params }: Request, res: Response, next: NextFunction) => {
  const file = params.file;
  if (!file.includes('/')) {
    res.sendFile(path.resolve('encryptionkeys/', file));
  } else {
    next(new Error('File names cannot contain forward slashes!'));
  }
};`,
  ),
  s(
    'VS-PATH',
    7,
    'server.ts',
    `
app.use('/infrastructure', (req, res, next) => {
  const filePath = path.resolve('infrastructure', path.normalize(req.path));
  if (!filePath.startsWith(path.resolve('infrastructure')) || filePath.endsWith('README.md')) {
    return res.status(403).end();
  }
  fs.readFile(filePath, 'utf8', (err, data) => (err ? next() : res.send(data)));
});`,
  ),
  s(
    'VS-PATH',
    8,
    'routes/profileImage.ts',
    `
export const upload = (req: Request, res: Response) => {
  const url = req.body.imageUrl;
  const ext = ['jpg', 'jpeg', 'png'].includes(url.split('.').pop()) ? url.split('.').pop() : 'jpg';
  fs.createWriteStream(\`uploads/\${req.user.id}.\${ext}\`);
  res.end();
};`,
  ),

  // ── VS-SSRF ──────────────────────────────────────────────
  v(
    'VS-SSRF',
    1,
    'routes/proxy.js',
    `
app.get('/proxy', async (req, res) => {
  const r = await fetch(req.query.url);
  res.send(await r.text());
});`,
  ),
  v(
    'VS-SSRF',
    2,
    'routes/webhook.ts',
    `
import axios from 'axios';
export async function testWebhook(req, res) {
  await axios.post(req.body.webhookUrl, { ping: true });
  res.sendStatus(204);
}`,
  ),
  v(
    'VS-SSRF',
    3,
    'routes/status.js',
    `
const http = require('http');
app.get('/status', (req, res) => {
  http.get(\`http://\${req.query.host}/health\`, (r) => r.pipe(res));
});`,
  ),
  v(
    'VS-SSRF',
    4,
    'routes/preview.js',
    `
const got = require('got');
app.get('/preview/:target', async (req, res) => {
  const body = await got(decodeURIComponent(req.params.target)).text();
  res.send(body);
});`,
  ),
  v(
    'VS-SSRF',
    5,
    'routes/image.ts',
    `
import axios from 'axios';
export async function image(req, res) {
  const { data } = await axios({ method: 'get', url: req.query.image, responseType: 'arraybuffer' });
  res.send(data);
}`,
  ),
  s(
    'VS-SSRF',
    1,
    'routes/github.js',
    `
app.get('/gh/:user', async (req, res) => {
  const r = await fetch(\`https://api.github.com/users/\${encodeURIComponent(req.params.user)}\`);
  res.json(await r.json());
});`,
  ),
  s(
    'VS-SSRF',
    2,
    'jobs/health.js',
    `
async function check() {
  const r = await fetch('https://api.example.com/health');
  return r.ok;
}`,
  ),
  s(
    'VS-SSRF',
    3,
    'lib/client.ts',
    `
import axios from 'axios';
const API_BASE = process.env.API_BASE;
export const listItems = () => axios.get(API_BASE + '/items');`,
  ),
  s(
    'VS-SSRF',
    4,
    'routes/services.js',
    `
const SERVICES = { billing: 'https://billing.internal/api', search: 'https://search.internal/api' };
app.get('/svc', async (req, res) => {
  const target = SERVICES[req.query.service];
  if (!target) return res.sendStatus(400);
  const r = await fetch(target);
  res.json(await r.json());
});`,
  ),
  s(
    'VS-SSRF',
    5,
    'lib/api.js',
    `
export async function fetchItems() {
  const r = await fetch(\`\${process.env.API_URL}/items\`);
  return r.json();
}`,
  ),

  // ── VS-CRYPTO ────────────────────────────────────────────
  v(
    'VS-CRYPTO',
    1,
    'auth/hash.js',
    `
const crypto = require('crypto');
function hashPassword(password) {
  return crypto.createHash('md5').update(password).digest('hex');
}`,
  ),
  v(
    'VS-CRYPTO',
    2,
    'auth/token.ts',
    `
import { createHash } from 'crypto';
export const fingerprint = (value: string) => createHash('sha1').update(value).digest('hex');`,
  ),
  v(
    'VS-CRYPTO',
    3,
    'lib/legacy.js',
    `
const crypto = require('crypto');
const cipher = crypto.createCipheriv('des-ede3-cbc', key, iv);`,
  ),
  v(
    'VS-CRYPTO',
    4,
    'lib/encrypt.js',
    `
const crypto = require('crypto');
function encrypt(data, key) {
  const cipher = crypto.createCipheriv('aes-128-ecb', key, null);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}`,
  ),
  v(
    'VS-CRYPTO',
    5,
    'client/hash.js',
    `
import CryptoJS from 'crypto-js';
export const hash = (password) => CryptoJS.MD5(password).toString();`,
  ),
  s(
    'VS-CRYPTO',
    1,
    'lib/digest.js',
    `
const crypto = require('crypto');
const digest = crypto.createHash('sha256').update(data).digest('hex');`,
  ),
  s(
    'VS-CRYPTO',
    2,
    'lib/encrypt.js',
    `
const crypto = require('crypto');
function encrypt(data, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([iv, cipher.update(data), cipher.final(), cipher.getAuthTag()]);
}`,
  ),
  s(
    'VS-CRYPTO',
    3,
    'auth/hash.js',
    `
const crypto = require('crypto');
const hash = (password, salt) => crypto.scryptSync(password, salt, 64).toString('hex');`,
  ),
  s(
    'VS-CRYPTO',
    4,
    'lib/sign.js',
    `
const crypto = require('crypto');
const signature = crypto.createHmac('sha256', process.env.SIGNING_KEY).update(body).digest('hex');`,
  ),
  s(
    'VS-CRYPTO',
    5,
    'lib/token.js',
    `
const crypto = require('crypto');
const token = crypto.randomBytes(32).toString('hex');`,
  ),

  // ── VS-DESER ─────────────────────────────────────────────
  v(
    'VS-DESER',
    1,
    'routes/profile.js',
    `
const serialize = require('node-serialize');
app.get('/profile', (req, res) => {
  const profile = serialize.unserialize(req.cookies.profile);
  res.json(profile);
});`,
  ),
  v(
    'VS-DESER',
    2,
    'routes/import.ts',
    `
import { unserialize } from 'node-serialize';
export function importData(req, res) {
  const data = unserialize(Buffer.from(req.body.data, 'base64').toString());
  res.json(data);
}`,
  ),
  v(
    'VS-DESER',
    3,
    'routes/config.js',
    `
const yaml = require('js-yaml');
app.post('/config', (req, res) => {
  const config = yaml.load(req.body.config, { schema: yaml.DEFAULT_FULL_SCHEMA });
  res.json(config);
});`,
  ),
  v(
    'VS-DESER',
    4,
    'lib/settings.js',
    `
const yaml = require('js-yaml');
const fs = require('fs');
const settings = yaml.unsafeLoad(fs.readFileSync('settings.yml', 'utf8'));`,
  ),
  v(
    'VS-DESER',
    5,
    'routes/state.js',
    `
const v8 = require('v8');
app.post('/state', (req, res) => {
  const state = v8.deserialize(Buffer.from(req.body.payload, 'base64'));
  res.json(state);
});`,
  ),
  s(
    'VS-DESER',
    1,
    'routes/import.js',
    `
app.post('/import', (req, res) => {
  const data = JSON.parse(req.body.data);
  res.json(data);
});`,
  ),
  s(
    'VS-DESER',
    2,
    'routes/config.js',
    `
const yaml = require('js-yaml');
app.post('/config', (req, res) => {
  res.json(yaml.load(req.body.config));
});`,
  ),
  s(
    'VS-DESER',
    3,
    'lib/parse.ts',
    `
import { z } from 'zod';
const Profile = z.object({ name: z.string() });
export const parseProfile = (raw: string) => Profile.parse(JSON.parse(raw));`,
  ),
  s(
    'VS-DESER',
    4,
    'lib/cache.js',
    `
const serialize = require('node-serialize');
const saved = serialize.serialize({ theme: 'dark' });`,
  ),
  s(
    'VS-DESER',
    5,
    'lib/clone.js',
    `
export const copy = (state) => structuredClone(state);`,
  ),

  // ── VS-CORS ──────────────────────────────────────────────
  v(
    'VS-CORS',
    1,
    'server.js',
    `
const cors = require('cors');
app.use(cors());`,
  ),
  v(
    'VS-CORS',
    2,
    'server.js',
    `
const cors = require('cors');
app.use(cors({ origin: '*' }));`,
  ),
  v(
    'VS-CORS',
    3,
    'server.js',
    `
const cors = require('cors');
app.use(cors({ origin: true, credentials: true }));`,
  ),
  v(
    'VS-CORS',
    4,
    'middleware/headers.js',
    `
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  next();
});`,
  ),
  v(
    'VS-CORS',
    5,
    'middleware/cors.js',
    `
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', req.headers.origin);
  res.header('Access-Control-Allow-Credentials', 'true');
  next();
});`,
  ),
  s(
    'VS-CORS',
    1,
    'server.js',
    `
const cors = require('cors');
app.use(cors({ origin: ['https://app.example.com'], credentials: true }));`,
  ),
  s(
    'VS-CORS',
    2,
    'middleware/headers.js',
    `
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');
  next();
});`,
  ),
  s(
    'VS-CORS',
    3,
    'server.ts',
    `
import cors from '@fastify/cors';
await app.register(cors, { origin: process.env.ALLOWED_ORIGIN });`,
  ),
  s(
    'VS-CORS',
    4,
    'server.js',
    `
const cors = require('cors');
const ALLOWED = ['https://app.example.com', 'https://admin.example.com'];
app.use(cors({ origin: (origin, cb) => cb(null, ALLOWED.includes(origin)) }));`,
  ),
  s(
    'VS-CORS',
    5,
    'middleware/json.js',
    `
app.use((req, res, next) => {
  res.setHeader('Content-Type', 'application/json');
  next();
});`,
  ),

  // ── VS-JWT ───────────────────────────────────────────────
  v(
    'VS-JWT',
    1,
    'middleware/auth.js',
    `
const jwt = require('jsonwebtoken');
function auth(req, res, next) {
  req.user = jwt.decode(req.headers.authorization.split(' ')[1]);
  next();
}`,
  ),
  v(
    'VS-JWT',
    2,
    'middleware/auth.js',
    `
const jwt = require('jsonwebtoken');
const verify = (token) => jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256', 'none'] });`,
  ),
  v(
    'VS-JWT',
    3,
    'lib/token.js',
    `
const jwt = require('jsonwebtoken');
const issue = (payload) => jwt.sign(payload, '', { algorithm: 'none' });`,
  ),
  v(
    'VS-JWT',
    4,
    'middleware/session.ts',
    `
import jwt from 'jsonwebtoken';
export const read = (token: string) => jwt.verify(token, process.env.JWT_SECRET!, { ignoreExpiration: true });`,
  ),
  v(
    'VS-JWT',
    5,
    'middleware/admin.ts',
    `
import { decodeJwt } from 'jose';
export function isAdmin(token: string) {
  const claims = decodeJwt(token);
  return claims.role === 'admin';
}`,
  ),
  s(
    'VS-JWT',
    1,
    'middleware/auth.js',
    `
const jwt = require('jsonwebtoken');
const verify = (token) => jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });`,
  ),
  s(
    'VS-JWT',
    2,
    'lib/token.js',
    `
const jwt = require('jsonwebtoken');
const issue = (user) => jwt.sign({ sub: user.id }, process.env.JWT_SECRET, { algorithm: 'HS256', expiresIn: '1h' });`,
  ),
  s(
    'VS-JWT',
    3,
    'middleware/auth.ts',
    `
import { jwtVerify } from 'jose';
export const verify = (token: string, key: Uint8Array) => jwtVerify(token, key, { algorithms: ['HS256'] });`,
  ),
  s(
    'VS-JWT',
    4,
    'lib/inspect.js',
    `
function headerOf(token) {
  return JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString());
}`,
  ),
  s(
    'VS-JWT',
    5,
    'middleware/rs.js',
    `
const jwt = require('jsonwebtoken');
const verify = (token) => jwt.verify(token, publicKey, { algorithms: ['RS256'], audience: 'api' });`,
  ),

  // 알고리즘을 고정하지 않은 검증 (구버전 express-jwt·jws, 공개 키 + 알고리즘 미지정)
  v(
    'VS-JWT',
    6,
    'lib/insecurity.ts',
    `
import expressJwt from 'express-jwt';
export const isAuthorized = () => expressJwt(({ secret: publicKey }) as any);`,
  ),
  v(
    'VS-JWT',
    7,
    'lib/insecurity.ts',
    `
import jws from 'jws';
export const verify = (token: string) => (jws.verify as (t: string, k: string) => boolean)(token, publicKey);`,
  ),
  v(
    'VS-JWT',
    8,
    'middleware/auth.js',
    `
const jwt = require('jsonwebtoken');
const verify = (token, cb) => jwt.verify(token, config.publicKey, cb);`,
  ),
  s(
    'VS-JWT',
    6,
    'lib/auth.ts',
    `
import { expressjwt } from 'express-jwt';
export const isAuthorized = () => expressjwt({ secret: publicKey, algorithms: ['RS256'] });`,
  ),
  s(
    'VS-JWT',
    7,
    'lib/auth.ts',
    `
import jws from 'jws';
export const verify = (token: string) => jws.verify(token, 'RS256', publicKey);`,
  ),
  s(
    'VS-JWT',
    8,
    'middleware/auth.js',
    `
const jwt = require('jsonwebtoken');
const verify = (token) => jwt.verify(token, process.env.JWT_SECRET);`,
  ),

  // ── VS-REDIRECT ──────────────────────────────────────────
  v(
    'VS-REDIRECT',
    1,
    'routes/login.js',
    `
app.post('/login', (req, res) => {
  res.redirect(req.query.returnTo);
});`,
  ),
  v(
    'VS-REDIRECT',
    2,
    'routes/logout.js',
    `
app.post('/logout', (req, res) => {
  res.redirect(302, req.body.next);
});`,
  ),
  v(
    'VS-REDIRECT',
    3,
    'public/after-login.js',
    `
const next = new URLSearchParams(location.search).get('next');
window.location.href = next;`,
  ),
  v(
    'VS-REDIRECT',
    4,
    'server/raw.js',
    `
function handler(req, res) {
  res.writeHead(302, { Location: req.query.url });
  res.end();
}`,
  ),
  v(
    'VS-REDIRECT',
    5,
    'app/login/LoginForm.tsx',
    `
'use client';
import { useRouter, useSearchParams } from 'next/navigation';
export function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const onSuccess = () => router.push(searchParams.get('callbackUrl'));
  return <button onClick={onSuccess}>로그인</button>;
}`,
  ),
  s(
    'VS-REDIRECT',
    1,
    'routes/login.js',
    `
app.post('/login', (req, res) => {
  res.redirect('/dashboard');
});`,
  ),
  s(
    'VS-REDIRECT',
    2,
    'routes/users.js',
    `
app.post('/users', (req, res) => {
  res.redirect(\`/users/\${req.params.id}\`);
});`,
  ),
  s(
    'VS-REDIRECT',
    3,
    'routes/login.js',
    `
const ALLOWED_REDIRECTS = ['/home', '/settings'];
app.post('/login', (req, res) => {
  const target = ALLOWED_REDIRECTS.includes(req.query.next) ? req.query.next : '/home';
  res.redirect(target);
});`,
  ),
  s(
    'VS-REDIRECT',
    4,
    'public/logout.js',
    `
function logout() {
  localStorage.clear();
  window.location.href = '/login';
}`,
  ),
  s(
    'VS-REDIRECT',
    5,
    'middleware.ts',
    `
import { NextResponse } from 'next/server';
export function middleware(request) {
  if (!request.cookies.get('session')) {
    return NextResponse.redirect(new URL('/login', request.url));
  }
  return NextResponse.next();
}`,
  ),

  // 요청 객체를 구조 분해한 입력
  v(
    'VS-REDIRECT',
    6,
    'routes/redirect.ts',
    `
export function performRedirect() {
  return ({ query }: Request, res: Response) => {
    res.redirect(query.to as string);
  };
}`,
  ),
  v(
    'VS-REDIRECT',
    7,
    'routes/next.js',
    `
router.get('/continue', (req, res) => {
  const { query } = req;
  res.redirect(query.next);
});`,
  ),
  s(
    'VS-REDIRECT',
    6,
    'routes/search.ts',
    `
export const search = ({ query }: Request, res: Response) => {
  res.redirect('/search?q=' + encodeURIComponent(String(query.q)));
};`,
  ),
  s(
    'VS-REDIRECT',
    7,
    'public/nav.js',
    `
export function openPage({ path }, base) {
  window.location.href = base + path;
}`,
  ),

  // ── VS-EVAL ──────────────────────────────────────────────
  v(
    'VS-EVAL',
    1,
    'routes/calc.js',
    `
app.post('/calc', (req, res) => {
  res.json({ result: eval(req.body.expression) });
});`,
  ),
  v(
    'VS-EVAL',
    2,
    'routes/formula.js',
    `
app.post('/formula', (req, res) => {
  const fn = new Function('a', 'b', req.body.code);
  res.json({ result: fn(1, 2) });
});`,
  ),
  v(
    'VS-EVAL',
    3,
    'public/refresh.js',
    `
const id = new URLSearchParams(location.search).get('id');
setTimeout('refresh(' + id + ')', 1000);`,
  ),
  v(
    'VS-EVAL',
    4,
    'routes/script.js',
    `
const vm = require('vm');
app.post('/script', (req, res) => {
  const result = vm.runInNewContext(req.body.script, { Math });
  res.json({ result });
});`,
  ),
  v(
    'VS-EVAL',
    5,
    'lib/legacy-json.js',
    `
function parseLegacy(rawJson) {
  return eval('(' + rawJson + ')');
}`,
  ),
  s(
    'VS-EVAL',
    1,
    'routes/import.js',
    `
app.post('/import', (req, res) => {
  res.json(JSON.parse(req.body.json));
});`,
  ),
  s(
    'VS-EVAL',
    2,
    'public/refresh.js',
    `
const id = new URLSearchParams(location.search).get('id');
setTimeout(() => refresh(id), 1000);`,
  ),
  s(
    'VS-EVAL',
    3,
    'routes/calc.js',
    `
const { evaluate } = require('mathjs');
app.post('/calc', (req, res) => {
  res.json({ result: evaluate(req.body.expression) });
});`,
  ),
  s(
    'VS-EVAL',
    4,
    'routes/sandbox.js',
    `
const vm = require('vm');
app.get('/double', (req, res) => {
  res.json({ result: vm.runInNewContext('x * 2', { x: Number(req.query.x) }) });
});`,
  ),
  s(
    'VS-EVAL',
    5,
    'lib/timer.js',
    `
function poll(task) {
  setInterval(task, 5000);
}`,
  ),
  // 샌드박스 eval: 코드는 고정이어도 샌드박스의 eval 함수에 입력을 넘기면 실행된다
  v(
    'VS-EVAL',
    6,
    'routes/b2bOrder.ts',
    `
import vm from 'node:vm';
import { eval as safeEval } from 'notevil';
export const b2bOrder = () => ({ body }: Request, res: Response) => {
  const orderLinesData = body.orderLinesData || '';
  const sandbox = { safeEval, orderLinesData };
  vm.createContext(sandbox);
  vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 });
  res.json({ ok: true });
};`,
  ),
  v(
    'VS-EVAL',
    7,
    'routes/calc.js',
    `
const safeEval = require('safe-eval');
router.post('/calc', (req, res) => res.json({ result: safeEval(req.body.expression) }));`,
  ),
  s(
    'VS-EVAL',
    6,
    'routes/report.js',
    `
const vm = require('vm');
router.post('/report', (req, res) => {
  const context = { items: req.body.items, total: 0 };
  vm.runInNewContext('for (const i of items) total += i.price', context);
  res.json({ total: context.total });
});`,
  ),
  s(
    'VS-EVAL',
    7,
    'lib/rules.js',
    `
const safeEval = require('safe-eval');
const DEFAULT_LIMIT = safeEval('60 * 60 * 24');`,
  ),
  // 숫자·고정 연산자로만 만든 식은 외부 입력이 없다 (캡차 문제 생성)
  s(
    'VS-EVAL',
    9,
    'routes/captcha.ts',
    `
export const captcha = () => (req: Request, res: Response) => {
  const operators = ['*', '+', '-'];
  const first = Math.floor(Math.random() * 10 + 1);
  const second = Math.floor(Math.random() * 10 + 1);
  const operator = operators[Math.floor(Math.random() * 3)];
  const expression = first.toString() + operator + second.toString();
  res.json({ question: expression, answer: eval(expression).toString() });
};`,
  ),
  // mathjs.eval: v6 이전 API (구버전 수식 RCE). 최신 evaluate 는 안전 사례 S3 참고
  v(
    'VS-EVAL',
    8,
    'core/appHandler.js',
    `
var mathjs = require('mathjs');
module.exports.calc = function (req, res) {
  res.render('app/calc', { output: mathjs.eval(req.body.eqn) });
};`,
  ),
  s(
    'VS-EVAL',
    8,
    'lib/units.js',
    `
const math = require('mathjs');
const SECONDS_PER_DAY = math.eval('60 * 60 * 24');`,
  ),

  // ── VS-XXE ───────────────────────────────────────────────
  v(
    'VS-XXE',
    1,
    'core/appHandler.js',
    `
var libxmljs = require('libxmljs');
module.exports.bulkProducts = function (req, res) {
  var products = libxmljs.parseXmlString(req.files.products.data.toString('utf8'), { noent: true, noblanks: true });
  res.json(products.root().childNodes().length);
};`,
  ),
  v(
    'VS-XXE',
    2,
    'routes/import.ts',
    `
import libxmljs from 'libxmljs2';
export const importXml = (req: Request, res: Response) => {
  const doc = libxmljs.parseXml(req.body, { noent: true, nonet: true });
  res.json({ name: doc.get('//name')?.text() });
};`,
  ),
  v(
    'VS-XXE',
    3,
    'lib/feed.js',
    `
const { parseXmlString } = require('libxmljs');
function readFeed(xml) {
  return parseXmlString(xml, { dtdload: true });
}`,
  ),
  v(
    'VS-XXE',
    4,
    'lib/invoice.js',
    `
const libxmljs = require('libxmljs');
const OPTIONS = { noblanks: true };
function parseInvoice(xml) {
  return libxmljs.parseXmlString(xml, { ...OPTIONS, noent: true });
}`,
  ),
  v(
    'VS-XXE',
    5,
    'routes/upload.js',
    `
const libxml = require('libxmljs2');
router.post('/upload', async (req, res) => {
  const doc = await libxml.parseXmlAsync(req.body.xml, { dtdload: true, noent: true });
  res.json(doc.toString());
});`,
  ),
  s(
    'VS-XXE',
    1,
    'core/appHandler.js',
    `
var libxmljs = require('libxmljs');
module.exports.bulkProducts = function (req, res) {
  var products = libxmljs.parseXmlString(req.files.products.data.toString('utf8'), { noblanks: true });
  res.json(products.root().childNodes().length);
};`,
  ),
  s(
    'VS-XXE',
    2,
    'routes/import.ts',
    `
import libxmljs from 'libxmljs2';
export const importXml = (req: Request, res: Response) => {
  const doc = libxmljs.parseXml(req.body, { noent: false, nonet: true });
  res.json({ name: doc.get('//name')?.text() });
};`,
  ),
  s(
    'VS-XXE',
    3,
    'routes/import.js',
    `
const xml2js = require('xml2js');
router.post('/import', (req, res) => xml2js.parseString(req.body, (err, result) => res.json(result)));`,
  ),
  s(
    'VS-XXE',
    4,
    'routes/feed.ts',
    `
import { XMLParser } from 'fast-xml-parser';
export const feed = (req: Request, res: Response) => res.json(new XMLParser().parse(req.body));`,
  ),
  s(
    'VS-XXE',
    5,
    'public/preview.js',
    `
function preview(xmlText) {
  const doc = new DOMParser().parseFromString(xmlText, 'application/xml');
  return doc.documentElement.nodeName;
}`,
  ),

  // ── VS-CLIENT-SECRET (바이브 코딩 스택: 공개 접두사가 붙은 서버 전용 키) ──
  v(
    'VS-CLIENT-SECRET',
    1,
    'app/chat/page.tsx',
    `
'use client';
import OpenAI from 'openai';
const openai = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY, dangerouslyAllowBrowser: true });
export default function Chat() {
  return <button onClick={() => openai.responses.create({ model: 'gpt-5', input: 'hi' })}>보내기</button>;
}`,
  ),
  v(
    'VS-CLIENT-SECRET',
    2,
    'src/lib/supabaseAdmin.ts',
    `
import { createClient } from '@supabase/supabase-js';
export const admin = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY);`,
  ),
  v(
    'VS-CLIENT-SECRET',
    3,
    '.env.example',
    `
NEXT_PUBLIC_SUPABASE_URL=
NEXT_PUBLIC_SUPABASE_ANON_KEY=
NEXT_PUBLIC_STRIPE_SECRET_KEY=`,
  ),
  v(
    'VS-CLIENT-SECRET',
    4,
    'src/components/Assistant.jsx',
    `
import Anthropic from '@anthropic-ai/sdk';
export function Assistant({ apiKey }) {
  const client = new Anthropic({ apiKey, dangerouslyAllowBrowser: true });
  return <Chat client={client} />;
}`,
  ),
  v(
    'VS-CLIENT-SECRET',
    5,
    'src/config.js',
    `
const { REACT_APP_GEMINI_API_KEY, REACT_APP_API_URL } = process.env;
export const gemini = new GoogleGenerativeAI(REACT_APP_GEMINI_API_KEY);
export const apiUrl = REACT_APP_API_URL;`,
  ),
  v(
    'VS-CLIENT-SECRET',
    6,
    'src/lib/ai.ts',
    `
import { PUBLIC_OPENAI_API_KEY } from '$env/static/public';
export const headers = { Authorization: 'Bearer ' + PUBLIC_OPENAI_API_KEY };`,
  ),
  s(
    'VS-CLIENT-SECRET',
    1,
    'lib/supabase.ts',
    `
import { createClient } from '@supabase/supabase-js';
export const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);`,
  ),
  s(
    'VS-CLIENT-SECRET',
    2,
    'app/api/chat/route.ts',
    `
import OpenAI from 'openai';
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const admin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
export async function POST(req: Request) {
  const { input } = await req.json();
  return Response.json(await openai.responses.create({ model: 'gpt-5', input }));
}`,
  ),
  s(
    'VS-CLIENT-SECRET',
    3,
    '.env.example',
    `
NEXT_PUBLIC_SUPABASE_URL=
NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=
NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=
SUPABASE_SECRET_KEY=
OPENAI_API_KEY=`,
  ),
  s(
    'VS-CLIENT-SECRET',
    4,
    'src/ai.ts',
    `
import OpenAI from 'openai';
export const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY, dangerouslyAllowBrowser: false });`,
  ),
  s(
    'VS-CLIENT-SECRET',
    5,
    'src/firebase.js',
    `
import { initializeApp } from 'firebase/app';
export const app = initializeApp({
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY,
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN,
});
export const recaptchaKey = import.meta.env.VITE_RECAPTCHA_SITE_KEY;`,
  ),
  s(
    'VS-CLIENT-SECRET',
    6,
    'src/lib/password.ts',
    `
export const minPasswordLength = Number(process.env.NEXT_PUBLIC_MIN_PASSWORD_LENGTH ?? 8);
export const signupUrl = process.env.NEXT_PUBLIC_SITE_URL + '/signup';`,
  ),

  // ── VS-OPEN-ACCESS (Supabase RLS·Firebase 보안 규칙) ──────────
  v(
    'VS-OPEN-ACCESS',
    1,
    'supabase/migrations/20260101000000_init.sql',
    `
create table public.profiles (
  id uuid primary key references auth.users,
  full_name text,
  phone text
);`,
  ),
  v(
    'VS-OPEN-ACCESS',
    2,
    'supabase/migrations/20260102000000_todos.sql',
    'alter table todos disable row level security;',
  ),
  v(
    'VS-OPEN-ACCESS',
    3,
    'supabase/migrations/20260103000000_posts.sql',
    `
create table posts (id bigint primary key generated always as identity, user_id uuid references auth.users, body text);
alter table posts enable row level security;
create policy "Anyone can update posts" on posts for update using (true);`,
  ),
  v(
    'VS-OPEN-ACCESS',
    4,
    'firestore.rules',
    `
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if true;
    }
  }
}`,
  ),
  v(
    'VS-OPEN-ACCESS',
    5,
    'firestore.rules',
    `
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if request.time < timestamp.date(2026, 11, 30);
    }
  }
}`,
  ),
  v(
    'VS-OPEN-ACCESS',
    6,
    'database.rules.json',
    `
{
  "rules": {
    ".read": true,
    ".write": true
  }
}`,
  ),
  v(
    'VS-OPEN-ACCESS',
    7,
    'storage.rules',
    `
rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /{allPaths=**} {
      allow read, write: if request.auth != null;
    }
  }
}`,
  ),
  s(
    'VS-OPEN-ACCESS',
    1,
    'supabase/migrations/20260101000000_init.sql',
    `
create table public.profiles (id uuid primary key references auth.users, full_name text);
alter table public.profiles enable row level security;
create policy "Public profiles are viewable" on profiles for select using (true);
create policy "Users update own profile" on profiles for update to authenticated using ((select auth.uid()) = id);`,
  ),
  s(
    'VS-OPEN-ACCESS',
    2,
    'supabase/migrations/20260103000000_posts.sql',
    `
create table if not exists "public"."posts" (id bigint primary key, user_id uuid not null, body text);
alter table "public"."posts" enable row level security;
-- create policy "x" on posts for delete using (true);  (주석은 무시)
create policy "Users delete own posts" on posts for delete to authenticated using (auth.uid() = user_id);
create policy "Users insert own posts" on posts for insert to authenticated with check (auth.uid() = user_id);`,
  ),
  s(
    'VS-OPEN-ACCESS',
    3,
    'db/schema.sql',
    `
CREATE TABLE users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  email VARCHAR(255) NOT NULL UNIQUE
) ENGINE=InnoDB;`,
  ),
  s(
    'VS-OPEN-ACCESS',
    4,
    'firestore.rules',
    `
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isOwner(userId) { return request.auth != null && request.auth.uid == userId; }
    match /users/{userId} {
      allow read, write: if isOwner(userId);
    }
    match /posts/{postId} {
      allow read: if true;
      allow create: if request.auth != null && request.resource.data.authorId == request.auth.uid;
    }
  }
}`,
  ),
  s(
    'VS-OPEN-ACCESS',
    5,
    'database.rules.json',
    `
{
  "rules": {
    ".read": false,
    ".write": false,
    "public": { ".read": true },
    "users": {
      "$uid": { ".read": "auth != null && auth.uid == $uid", ".write": "auth != null && auth.uid == $uid" }
    }
  }
}`,
  ),
  s(
    'VS-OPEN-ACCESS',
    6,
    'supabase/migrations/20260104000000_private.sql',
    `
create table private.audit_log (id bigint primary key, event text);
create policy "Service role manages audit" on private.audit_log for all to service_role using (true);`,
  ),

  // ── Next.js Route Handler 본문 (await req.json()·formData()·text()) ──
  v(
    'VS-SSRF',
    6,
    'app/api/webhooks/test/route.ts',
    `
import { NextResponse } from 'next/server';

export async function POST(req: Request) {
  const body = await req.json();
  const res = await fetch(body.webhookUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text: '연결 테스트' }),
  });
  return NextResponse.json({ status: res.status });
}`,
  ),
  v(
    'VS-SSRF',
    7,
    'app/api/og-image/route.ts',
    `
import { type NextRequest, NextResponse } from 'next/server';

export async function POST(request: NextRequest) {
  const { imageUrl } = await request.json();
  const image = await fetch(imageUrl);
  return new NextResponse(image.body, { headers: { 'Content-Type': 'image/png' } });
}`,
  ),
  v(
    'VS-SQLI',
    6,
    'app/api/admin/query/route.ts',
    `
import { pool } from '@/lib/db';

export async function POST(req: Request) {
  const statement = await req.text();
  const { rows } = await pool.query(statement);
  return Response.json(rows);
}`,
  ),
  v(
    'VS-PATH',
    8,
    'app/api/files/route.ts',
    `
import { readFile } from 'node:fs/promises';
import path from 'node:path';

export async function POST(req: Request) {
  const form = await req.formData();
  const name = form.get('name') as string;
  const data = await readFile(path.join(process.cwd(), 'uploads', name));
  return new Response(data);
}`,
  ),
  v(
    'VS-NOSQL',
    6,
    'app/api/login/route.ts',
    `
export async function POST(req: Request) {
  const { email, password } = await req.json();
  const user = await db.collection('users').findOne({ email, password });
  if (!user) return Response.json({ error: '로그인 실패' }, { status: 401 });
  return Response.json({ id: user._id });
}`,
  ),
  // 허용 목록으로 호스트를 검증한 웹훅 주소
  s(
    'VS-SSRF',
    6,
    'app/api/webhooks/test/route.ts',
    `
import { NextResponse } from 'next/server';

const ALLOWED_HOSTS = new Set(['hooks.slack.com', 'discord.com']);

export async function POST(req: Request) {
  const body = await req.json();
  const target = new URL(body.webhookUrl);
  if (target.protocol !== 'https:' || !ALLOWED_HOSTS.has(target.hostname)) {
    return NextResponse.json({ error: '허용되지 않은 주소입니다' }, { status: 400 });
  }
  const res = await fetch(target, { method: 'POST', body: JSON.stringify({ text: '연결 테스트' }) });
  return NextResponse.json({ status: res.status });
}`,
  ),
  // 서버가 직접 부른 외부 API 의 응답(res.json())은 사용자 입력이 아니다
  s(
    'VS-SSRF',
    7,
    'app/api/cron/revalidate/route.ts',
    `
export async function GET() {
  const res = await fetch(\`\${process.env.CMS_URL}/api/settings\`);
  const settings = await res.json();
  await fetch(settings.revalidateUrl, { method: 'POST' });
  return Response.json({ ok: true });
}`,
  ),
  s(
    'VS-SQLI',
    6,
    'app/api/search/route.ts',
    `
import { pool } from '@/lib/db';

export async function POST(req: Request) {
  const keyword = await req.text();
  const { rows } = await pool.query('SELECT id, title FROM posts WHERE title ILIKE $1', [\`%\${keyword}%\`]);
  return Response.json(rows);
}`,
  ),
  s(
    'VS-PATH',
    9,
    'app/api/files/route.ts',
    `
import { readFile } from 'node:fs/promises';
import path from 'node:path';

const PUBLIC_FILES = new Set(['terms.pdf', 'privacy.pdf']);

export async function POST(req: Request) {
  const form = await req.formData();
  const name = form.get('name') as string;
  if (!PUBLIC_FILES.has(name)) return new Response('Not found', { status: 404 });
  const data = await readFile(path.join(process.cwd(), 'public-files', name));
  return new Response(data);
}`,
  ),
  s(
    'VS-NOSQL',
    7,
    'app/api/login/route.ts',
    `
export async function POST(req: Request) {
  const { email, password } = await req.json();
  if (typeof email !== 'string' || typeof password !== 'string') {
    return Response.json({ error: '잘못된 요청' }, { status: 400 });
  }
  const user = await db.collection('users').findOne({ email });
  if (!user || !(await verifyPassword(password, user.passwordHash))) {
    return Response.json({ error: '로그인 실패' }, { status: 401 });
  }
  return Response.json({ id: user._id });
}`,
  ),
  // URL 검증처럼 보이지만 목적지를 제한하지 않는 검사: 형식만 보는 함수, 요청이 보낸 허용 목록
  v(
    'VS-SSRF',
    8,
    'app/api/proxy/route.ts',
    `
import { isString } from 'lodash';

export async function POST(req: Request) {
  const { url } = await req.json();
  if (!isString(url)) return Response.json({ error: 'url 이 필요합니다' }, { status: 400 });
  const res = await fetch(url);
  return new Response(res.body);
}`,
  ),
  v(
    'VS-SSRF',
    9,
    'app/api/jobs/callback/route.ts',
    `
const isValidUrl = (value: string) => {
  try {
    new URL(value);
    return true;
  } catch {
    return false;
  }
};

export async function POST(req: Request) {
  const body = await req.json();
  if (!isValidUrl(body.callbackUrl)) return Response.json({ error: '잘못된 주소' }, { status: 400 });
  await fetch(body.callbackUrl, { method: 'POST', body: JSON.stringify({ status: 'done' }) });
  return Response.json({ ok: true });
}`,
  ),
  v(
    'VS-SSRF',
    10,
    'app/api/import/route.ts',
    `
export async function POST(req: Request) {
  const body = await req.json();
  if (!body.allowlist.includes(body.url)) return Response.json({ error: '허용되지 않은 주소' }, { status: 403 });
  const res = await fetch(body.url);
  return Response.json(await res.json());
}`,
  ),
  // 고정 목록을 쓰는 검사 함수 (이름에 allow 가 들어 있다)
  s(
    'VS-SSRF',
    8,
    'app/api/proxy/route.ts',
    `
const ALLOWED_HOSTS = ['api.github.com', 'api.stripe.com'];
const isAllowedHost = (host: string) => ALLOWED_HOSTS.includes(host);

export async function POST(req: Request) {
  const { url } = await req.json();
  const target = new URL(url);
  if (!isAllowedHost(target.hostname)) return Response.json({ error: '허용되지 않은 호스트' }, { status: 400 });
  return fetch(target);
}`,
  ),

  // ── 허용 목록 검증 기준 (경로·리다이렉트도 SSRF 와 같은 기준) ──
  // 형식만 보는 검사 함수, 요청이 보낸 목록은 검증이 아니다
  v(
    'VS-PATH',
    9,
    'app/api/download/route.ts',
    `
import { readFile } from 'node:fs/promises';
import path from 'node:path';

const isValidFilename = (name: string) => typeof name === 'string' && name.length > 0 && name.length < 255;

export async function POST(req: Request) {
  const { name } = await req.json();
  if (!isValidFilename(name)) return new Response('잘못된 파일 이름', { status: 400 });
  return new Response(await readFile(path.join(process.cwd(), 'uploads', name)));
}`,
  ),
  v(
    'VS-PATH',
    10,
    'routes/export.js',
    `
router.post('/export', (req, res) => {
  const { file, allowedFiles } = req.body;
  if (!allowedFiles.includes(file)) return res.sendStatus(403);
  res.sendFile(path.join(__dirname, 'exports', file));
});`,
  ),
  v(
    'VS-REDIRECT',
    8,
    'routes/auth.js',
    `
const isValidUrl = (value) => /^https?:\\/\\//.test(value);

router.get('/login/callback', (req, res) => {
  const next = isValidUrl(req.query.next) ? req.query.next : '/';
  res.redirect(next);
});`,
  ),
  v(
    'VS-REDIRECT',
    9,
    'routes/sso.js',
    `
router.post('/sso/return', (req, res) => {
  const { returnTo, allowedReturnUrls } = req.body;
  const target = allowedReturnUrls.includes(returnTo) ? returnTo : '/';
  res.redirect(target);
});`,
  ),
  s(
    'VS-PATH',
    10,
    'app/api/legal/route.ts',
    `
import { readFile } from 'node:fs/promises';
import path from 'node:path';

const DOCUMENTS = ['terms.pdf', 'privacy.pdf'];
const isAllowedDocument = (name: string) => DOCUMENTS.includes(name);

export async function POST(req: Request) {
  const { name } = await req.json();
  if (!isAllowedDocument(name)) return new Response('Not found', { status: 404 });
  return new Response(await readFile(path.join(process.cwd(), 'legal', name)));
}`,
  ),
  s(
    'VS-REDIRECT',
    8,
    'routes/login.js',
    `
const ALLOWED_RETURN_PATHS = ['/dashboard', '/settings', '/billing'];
const isAllowedReturnPath = (value) => ALLOWED_RETURN_PATHS.includes(value);

router.get('/login/done', (req, res) => {
  const target = isAllowedReturnPath(req.query.returnTo) ? req.query.returnTo : '/dashboard';
  res.redirect(target);
});`,
  ),
  // 고정 목록이라도 요청을 처리하는 함수 안에서 값을 더하면 검증이 아니다 (모듈 수준의 설정값 추가는 허용)
  v(
    'VS-SSRF',
    11,
    'app/api/webhooks/test/route.ts',
    `
const ALLOWED_HOSTS = new Set(['hooks.slack.com', 'discord.com']);

export async function POST(req: Request) {
  const { webhookUrl, extraHost } = await req.json();
  if (extraHost) ALLOWED_HOSTS.add(extraHost);
  const target = new URL(webhookUrl);
  if (!ALLOWED_HOSTS.has(target.hostname)) return Response.json({ error: '허용되지 않은 호스트' }, { status: 400 });
  await fetch(target, { method: 'POST' });
  return Response.json({ ok: true });
}`,
  ),
  s(
    'VS-SSRF',
    9,
    'app/api/webhooks/test/route.ts',
    `
const ALLOWED_HOSTS = new Set(['hooks.slack.com']);
if (process.env.EXTRA_WEBHOOK_HOST) ALLOWED_HOSTS.add(process.env.EXTRA_WEBHOOK_HOST);

export async function POST(req: Request) {
  const { webhookUrl } = await req.json();
  const target = new URL(webhookUrl);
  if (!ALLOWED_HOSTS.has(target.hostname)) return Response.json({ error: '허용되지 않은 호스트' }, { status: 400 });
  await fetch(target, { method: 'POST' });
  return Response.json({ ok: true });
}`,
  ),
  // 뜻이 반대인 이름(isDisallowedHost)은 참이면 위험: 참일 때 돌아가야 검증이다
  v(
    'VS-SSRF',
    12,
    'app/api/fetch-preview/route.ts',
    `
import { isDisallowedHost } from '@/lib/net';

export async function POST(req: Request) {
  const { url } = await req.json();
  const target = new URL(url);
  if (isDisallowedHost(target.hostname)) console.warn('내부망 주소 요청:', target.hostname);
  const res = await fetch(target);
  return new Response(res.body);
}`,
  ),
  s(
    'VS-SSRF',
    10,
    'app/api/fetch-preview/route.ts',
    `
const BLOCKED_HOSTS = new Set(['localhost', '127.0.0.1', '169.254.169.254', 'metadata.google.internal']);
const isDisallowedHost = (host: string) => BLOCKED_HOSTS.has(host) || host.endsWith('.internal');

export async function POST(req: Request) {
  const { url } = await req.json();
  const target = new URL(url);
  if (target.protocol !== 'https:' || isDisallowedHost(target.hostname)) {
    return Response.json({ error: '허용되지 않은 주소' }, { status: 400 });
  }
  const res = await fetch(target);
  return new Response(res.body);
}`,
  ),
  // NextResponse.redirect(url, 303) 의 목적지는 첫 인자, new URL(값, req.url) 은 값이 같은 사이트 경로인지로 판단
  v(
    'VS-REDIRECT',
    10,
    'app/api/auth/login/route.ts',
    `
import { NextResponse } from 'next/server';

export async function POST(req: Request) {
  const form = await req.formData();
  // … 로그인 처리 …
  const next = String(form.get('next') ?? '/');
  return NextResponse.redirect(new URL(next, req.url), 303);
}`,
  ),
  s(
    'VS-REDIRECT',
    9,
    'app/api/auth/login/route.ts',
    `
import { NextResponse } from 'next/server';

const RETURN_PATHS = ['/dashboard', '/settings'];

export async function POST(req: Request) {
  const form = await req.formData();
  const next = String(form.get('next') ?? '');
  const target = RETURN_PATHS.includes(next) ? next : '/dashboard';
  return NextResponse.redirect(new URL(target, req.url), 303);
}`,
  ),

  // ── 검증 기준 후속: new URL 기준 주소, 멤버 식 검사, 우회되는 모양 검사, Fetch·Next.js 리다이렉트 ──
  // new URL(고정 경로, 사용자 입력): 상대 경로는 기준 주소의 호스트로 간다
  v(
    'VS-REDIRECT',
    11,
    'app/api/tenants/switch/route.ts',
    `
import { NextResponse } from 'next/server';

export async function POST(req: Request) {
  const body = await req.json();
  return NextResponse.redirect(new URL('/home', body.tenantUrl));
}`,
  ),
  v(
    'VS-SSRF',
    13,
    'app/api/integrations/check/route.ts',
    `
export async function POST(req: Request) {
  const body = await req.json();
  const res = await fetch(new URL('/api/health', body.apiBase));
  return Response.json({ ok: res.ok });
}`,
  ),
  s(
    'VS-SSRF',
    11,
    'app/api/integrations/check/route.ts',
    `
const ALLOWED_HOSTS = new Set(['api.partner-a.com', 'api.partner-b.com']);

export async function POST(req: Request) {
  const body = await req.json();
  const base = new URL(body.apiBase);
  if (base.protocol !== 'https:' || !ALLOWED_HOSTS.has(base.hostname)) {
    return Response.json({ error: '허용되지 않은 주소' }, { status: 400 });
  }
  const res = await fetch(new URL('/api/health', base));
  return Response.json({ ok: res.ok });
}`,
  ),
  // 변수에 담지 않은 요청 값(req.query.file·body.file)을 그대로 검사해도 같은 값이면 검증이다
  s(
    'VS-PATH',
    11,
    'routes/docs.js',
    `
const DOCS = ['terms.pdf', 'privacy.pdf'];
app.get('/docs', (req, res) => {
  if (!DOCS.includes(req.query.file)) return res.sendStatus(404);
  res.send(fs.readFileSync(path.join(__dirname, 'docs', req.query.file)));
});`,
  ),
  s(
    'VS-PATH',
    12,
    'app/api/docs/route.ts',
    `
import { readFile } from 'node:fs/promises';
import path from 'node:path';

const DOCS = ['terms.pdf', 'privacy.pdf'];

export async function POST(req: Request) {
  const body = await req.json();
  if (!DOCS.includes(body.file)) return new Response('Not found', { status: 404 });
  return new Response(await readFile(path.join(process.cwd(), 'docs', body.file)));
}`,
  ),
  v(
    'VS-PATH',
    11,
    'routes/docs.js',
    `
const DOCS = ['terms.pdf', 'privacy.pdf'];
app.get('/docs', (req, res) => {
  if (!DOCS.includes(req.query.name)) return res.sendStatus(404);
  res.send(fs.readFileSync(path.join(__dirname, 'docs', req.query.file)));
});`,
  ),
  // '/' 로 시작하고 '//' 가 아닌지만 보는 검사는 /\evil.com·/<탭>/evil.com 으로 우회된다 (이전 VS-REDIRECT 가이드의 코드)
  v(
    'VS-REDIRECT',
    12,
    'routes/login.js',
    `
router.post('/login', (req, res) => {
  const next = String(req.query.next ?? '/');
  res.redirect(next.startsWith('/') && !next.startsWith('//') ? next : '/');
});`,
  ),
  v(
    'VS-REDIRECT',
    13,
    'app/api/auth/callback/route.ts',
    `
import { NextResponse } from 'next/server';

export async function GET(req: Request) {
  const next = new URL(req.url).searchParams.get('next') ?? '/';
  const target = /^\\/(?!\\/)/.test(next) ? next : '/';
  return NextResponse.redirect(new URL(target, req.url));
}`,
  ),
  // URL 파서로 해석한 출처를 비교하면 우회되지 않는다 (현재 VS-REDIRECT 가이드의 코드)
  s(
    'VS-REDIRECT',
    10,
    'routes/login.js',
    `
const APP_ORIGIN = 'https://app.example.com';
router.post('/login', (req, res) => {
  const target = new URL(String(req.query.next ?? '/'), APP_ORIGIN);
  res.redirect(target.origin === APP_ORIGIN ? target.pathname + target.search : '/');
});`,
  ),
  s(
    'VS-REDIRECT',
    11,
    'app/api/auth/callback/route.ts',
    `
import { NextResponse } from 'next/server';

export async function GET(req: Request) {
  const next = new URL(req.url).searchParams.get('next') ?? '/';
  const sameSite = new URL(next, req.url).origin === new URL(req.url).origin;
  return NextResponse.redirect(new URL(sameSite ? next : '/', req.url));
}`,
  ),
  // Fetch API 의 Response.redirect, next/navigation 의 redirect()
  v(
    'VS-REDIRECT',
    14,
    'app/api/oauth/return/route.ts',
    `
export async function POST(req: Request) {
  const { returnUrl } = await req.json();
  return Response.redirect(returnUrl, 302);
}`,
  ),
  v(
    'VS-REDIRECT',
    15,
    'app/after-login/page.tsx',
    `
'use client';
import { redirect, useSearchParams } from 'next/navigation';

export default function AfterLogin() {
  const next = useSearchParams().get('next') ?? '/';
  redirect(next);
}`,
  ),
  s(
    'VS-REDIRECT',
    12,
    'app/after-login/page.tsx',
    `
'use client';
import { redirect, useSearchParams } from 'next/navigation';

const RETURN_PATHS = ['/dashboard', '/settings'];

export default function AfterLogin() {
  const next = useSearchParams().get('next') ?? '/';
  redirect(RETURN_PATHS.includes(next) ? next : '/dashboard');
}`,
  ),

  // ── 리다이렉트 if 문 검증, Next.js 입력 출처(page searchParams·서버 액션), 검사 뒤 재대입 ──
  // if 문으로 허용 목록을 확인하고 벗어나면 돌아가야 검증이다
  s(
    'VS-REDIRECT',
    13,
    'routes/auth.js',
    `
const RETURN_PATHS = ['/dashboard', '/settings'];
router.get('/login/done', (req, res) => {
  const next = String(req.query.next ?? '/');
  if (!RETURN_PATHS.includes(next)) return res.redirect('/dashboard');
  res.redirect(next);
});`,
  ),
  v(
    'VS-REDIRECT',
    16,
    'routes/auth.js',
    `
const RETURN_PATHS = ['/dashboard', '/settings'];
router.get('/login/done', (req, res) => {
  const next = String(req.query.next ?? '/');
  if (!RETURN_PATHS.includes(next)) console.warn('허용되지 않은 이동 경로', next);
  res.redirect(next);
});`,
  ),
  v(
    'VS-REDIRECT',
    17,
    'routes/auth.js',
    `
const RETURN_PATHS = ['/dashboard', '/settings'];
router.get('/login/done', (req, res) => {
  const next = String(req.query.next ?? '/');
  if (RETURN_PATHS.includes(next)) return res.redirect('/dashboard');
  res.redirect(next);
});`,
  ),
  // 다른 모듈의 검사 함수는 이름(isRedirectAllowed)만으로 믿지 않는다: Juice Shop 의 것은 부분 문자열만 본다
  v(
    'VS-REDIRECT',
    19,
    'routes/redirect.js',
    `
const security = require('../lib/insecurity');
router.get('/redirect', (req, res) => {
  const to = String(req.query.to);
  if (!security.isRedirectAllowed(to)) return res.status(406).send('허용되지 않은 주소');
  res.redirect(to);
});`,
  ),
  // 서버 컴포넌트 page 의 searchParams (Next.js 15 는 Promise), 서버 액션('use server')의 인자는 사용자 입력이다
  v(
    'VS-REDIRECT',
    18,
    'app/login/done/page.tsx',
    `
import { redirect } from 'next/navigation';

export default async function LoginDone({ searchParams }: { searchParams: Promise<{ next?: string }> }) {
  const { next } = await searchParams;
  redirect(next ?? '/');
}`,
  ),
  v(
    'VS-PATH',
    12,
    'app/docs/page.tsx',
    `
import fs from 'node:fs';
import path from 'node:path';

export default function DocsPage({ searchParams }: { searchParams: { file?: string } }) {
  const content = fs.readFileSync(path.join(process.cwd(), 'docs', searchParams.file ?? 'index.md'), 'utf8');
  return <article>{content}</article>;
}`,
  ),
  v(
    'VS-SSRF',
    14,
    'app/settings/actions.ts',
    `
'use server';

export async function testWebhook(formData: FormData) {
  const url = String(formData.get('webhookUrl'));
  const res = await fetch(url, { method: 'POST', body: JSON.stringify({ text: '연결 테스트' }) });
  return { status: res.status };
}`,
  ),
  v(
    'VS-SQLI',
    7,
    'app/posts/actions.ts',
    `
'use server';
import { pool } from '@/lib/db';

export async function deletePost(postId: string) {
  await pool.query('DELETE FROM posts WHERE id = ' + postId);
}`,
  ),
  s(
    'VS-REDIRECT',
    14,
    'app/login/done/page.tsx',
    `
import { redirect } from 'next/navigation';

const RETURN_PATHS = ['/dashboard', '/settings'];

export default async function LoginDone({ searchParams }: { searchParams: Promise<{ next?: string }> }) {
  const { next = '/dashboard' } = await searchParams;
  redirect(RETURN_PATHS.includes(next) ? next : '/dashboard');
}`,
  ),
  s(
    'VS-SSRF',
    12,
    'app/settings/actions.ts',
    `
'use server';

const ALLOWED_HOSTS = new Set(['hooks.slack.com', 'discord.com']);

export async function testWebhook(formData: FormData) {
  const target = new URL(String(formData.get('webhookUrl')));
  if (!ALLOWED_HOSTS.has(target.hostname)) return { error: '허용되지 않은 주소' };
  const res = await fetch(target, { method: 'POST', body: JSON.stringify({ text: '연결 테스트' }) });
  return { status: res.status };
}`,
  ),
  // 검사한 뒤 같은 멤버에 다른 값을 넣으면 검증이 아니다 (검사 전에 정리하는 것은 괜찮다)
  v(
    'VS-PATH',
    13,
    'routes/docs.js',
    `
const DOCS = ['terms.pdf', 'privacy.pdf'];
app.get('/docs', (req, res) => {
  if (!DOCS.includes(req.query.file)) return res.sendStatus(404);
  if (req.query.lang) req.query.file = req.query.lang + '/' + req.query.file;
  res.send(fs.readFileSync(path.join(__dirname, 'docs', req.query.file)));
});`,
  ),
  s(
    'VS-PATH',
    13,
    'routes/docs.js',
    `
const DOCS = ['terms.pdf', 'privacy.pdf'];
app.get('/docs', (req, res) => {
  req.query.file = String(req.query.file ?? '').trim();
  if (!DOCS.includes(req.query.file)) return res.sendStatus(404);
  res.send(fs.readFileSync(path.join(__dirname, 'docs', req.query.file)));
});`,
  ),

  // ── 이름 기반 검사 함수는 같은 파일에 정의한 것만 믿는다 (SSRF·경로·리다이렉트 공통) ──
  // 다른 모듈에서 가져온 검사 함수는 구현을 볼 수 없어 이름(allow·disallow)이 있어도 검증으로 보지 않는다
  v(
    'VS-SSRF',
    15,
    'app/api/fetch-preview/route.ts',
    `
import { isDisallowedHost } from '@/lib/net';

export async function POST(req: Request) {
  const { url } = await req.json();
  const target = new URL(url);
  if (target.protocol !== 'https:' || isDisallowedHost(target.hostname)) {
    return Response.json({ error: '허용되지 않은 주소' }, { status: 400 });
  }
  const res = await fetch(target);
  return new Response(res.body);
}`,
  ),
  v(
    'VS-PATH',
    14,
    'routes/download.js',
    `
const { isAllowedFile } = require('../lib/files');
app.get('/download', (req, res) => {
  if (!isAllowedFile(req.query.name)) return res.sendStatus(404);
  res.sendFile(path.join(__dirname, 'files', req.query.name));
});`,
  ),
  s(
    'VS-PATH',
    14,
    'routes/download.js',
    `
const FILES = ['manual.pdf', 'license.txt'];
function isAllowedFile(name) {
  return FILES.includes(name);
}
app.get('/download', (req, res) => {
  if (!isAllowedFile(req.query.name)) return res.sendStatus(404);
  res.sendFile(path.join(__dirname, 'files', req.query.name));
});`,
  ),
  // 동적 경로 params([name]·[host]·[tenant])는 URL 에서 오는 사용자 입력이다: page·layout·route, await·구조 분해·context.params
  v(
    'VS-PATH',
    15,
    'app/api/files/[name]/route.ts',
    `
import { readFile } from 'node:fs/promises';
import path from 'node:path';

export async function GET(req: Request, { params }: { params: Promise<{ name: string }> }) {
  const { name } = await params;
  return new Response(await readFile(path.join(process.cwd(), 'uploads', name)));
}`,
  ),
  v(
    'VS-SSRF',
    16,
    'app/status/[host]/page.tsx',
    `
export default async function StatusPage({ params }: { params: Promise<{ host: string }> }) {
  const { host } = await params;
  const res = await fetch(\`http://\${host}/health\`);
  return <p>{res.ok ? '정상' : '오류'}</p>;
}`,
  ),
  v(
    'VS-PATH',
    16,
    'app/[tenant]/layout.tsx',
    `
import { readFile } from 'node:fs/promises';
import path from 'node:path';

export default async function TenantLayout({ children, params }) {
  const { tenant } = await params;
  const css = await readFile(path.join(process.cwd(), 'themes', \`\${tenant}.css\`), 'utf8');
  return (
    <>
      <style>{css}</style>
      {children}
    </>
  );
}`,
  ),
  v(
    'VS-SSRF',
    17,
    'app/api/regions/[region]/route.ts',
    `
export async function GET(req: Request, context: { params: Promise<{ region: string }> }) {
  const { region } = await context.params;
  return fetch(\`https://\${region}.api.example.com/v1/status\`);
}`,
  ),
  s(
    'VS-PATH',
    15,
    'app/api/files/[name]/route.ts',
    `
import { readFile } from 'node:fs/promises';
import path from 'node:path';

const FILES = ['manual.pdf', 'license.txt'];

export async function GET(req: Request, { params }: { params: Promise<{ name: string }> }) {
  const { name } = await params;
  if (!FILES.includes(name)) return new Response('Not found', { status: 404 });
  return new Response(await readFile(path.join(process.cwd(), 'files', name)));
}`,
  ),
];
