/**
 * 파일 단위 보안 분석기.
 * JS/TS·HTML(<script>·이벤트 속성·javascript: URL)은 Babel AST + 오염 추적으로 12종 규칙을 검사하고, 시크릿은 모든 파일에서 패턴 매칭으로 병행 탐지한다.
 */
import { type ParserOptions, parse } from '@babel/parser';
import traverse from '@babel/traverse';
import type * as t from '@babel/types';
import { isAstLanguage, type Language, skipsNamedSecrets, usesJsx } from './languages.js';
import { getRule, type RuleCode, type Severity } from './rules.js';
import {
  isLikelySecretValue,
  maskValue,
  SENSITIVE_NAME,
  scanSecretAssignmentsText,
  scanSecretTokens,
} from './secrets.js';
import {
  type AnyPath,
  dynamicPaths,
  isGuardedConditional,
  isNumericSafe,
  isSanitizerCall,
  isStaticValue,
  leadingStatic,
  memberChain,
  propertyName,
  rootName,
  staticText,
  stringSegments,
  TaintTracker,
} from './taint.js';

export type Confidence = 'HIGH' | 'MEDIUM' | 'LOW';

export interface Finding {
  ruleCode: RuleCode;
  severity: Severity;
  startLine: number;
  endLine: number;
  startCol: number | null;
  endCol: number | null;
  message: string;
  confidence: Confidence;
}

export interface AnalysisResult {
  findings: Finding[];
  parseError: string | null;
}

// ── 모듈 식별 ────────────────────────────────────────────

type ModuleKey =
  | 'child_process'
  | 'shelljs'
  | 'fs'
  | 'jsonwebtoken'
  | 'jose'
  | 'express-jwt'
  | 'jws'
  | 'cors'
  | 'node-serialize'
  | 'js-yaml'
  | 'crypto'
  | 'crypto-js'
  | 'md5'
  | 'sha1'
  | 'vm'
  | 'v8'
  | 'http'
  | 'axios'
  | 'got'
  | 'node-fetch'
  | 'request'
  | 'superagent'
  | 'needle';

const MODULE_SOURCES: Record<string, ModuleKey> = {
  child_process: 'child_process',
  'node:child_process': 'child_process',
  shelljs: 'shelljs',
  fs: 'fs',
  'node:fs': 'fs',
  'fs/promises': 'fs',
  'node:fs/promises': 'fs',
  'fs-extra': 'fs',
  'graceful-fs': 'fs',
  jsonwebtoken: 'jsonwebtoken',
  jose: 'jose',
  'express-jwt': 'express-jwt',
  jws: 'jws',
  cors: 'cors',
  '@fastify/cors': 'cors',
  'node-serialize': 'node-serialize',
  'serialize-to-js': 'node-serialize',
  funcster: 'node-serialize',
  'js-yaml': 'js-yaml',
  crypto: 'crypto',
  'node:crypto': 'crypto',
  'crypto-js': 'crypto-js',
  md5: 'md5',
  sha1: 'sha1',
  vm: 'vm',
  'node:vm': 'vm',
  v8: 'v8',
  'node:v8': 'v8',
  http: 'http',
  https: 'http',
  'node:http': 'http',
  'node:https': 'http',
  axios: 'axios',
  got: 'got',
  'node-fetch': 'node-fetch',
  undici: 'node-fetch',
  request: 'request',
  superagent: 'superagent',
  needle: 'needle',
};

/** import 없이 쓰인 조각 코드를 위한 관용적 이름 */
const CONVENTIONAL_NAMES: Record<string, ModuleKey> = {
  fs: 'fs',
  fsp: 'fs',
  fsPromises: 'fs',
  child_process: 'child_process',
  childProcess: 'child_process',
  cp: 'child_process',
  shell: 'shelljs',
  jwt: 'jsonwebtoken',
  jsonwebtoken: 'jsonwebtoken',
  axios: 'axios',
  got: 'got',
  crypto: 'crypto',
  CryptoJS: 'crypto-js',
  vm: 'vm',
  v8: 'v8',
  http: 'http',
  https: 'http',
  yaml: 'js-yaml',
  jsyaml: 'js-yaml',
  serialize: 'node-serialize',
  superagent: 'superagent',
};

interface Imports {
  namespaces: Map<string, ModuleKey>;
  named: Map<string, { module: ModuleKey; imported: string }>;
}

interface Callee {
  module: ModuleKey | 'global' | null;
  fn: string;
  root: string | null;
}

function requireSource(node: t.Node | null | undefined): string | null {
  if (
    node?.type === 'CallExpression' &&
    node.callee.type === 'Identifier' &&
    node.callee.name === 'require' &&
    node.arguments[0]?.type === 'StringLiteral'
  ) {
    return node.arguments[0].value;
  }
  return null;
}

function collectImports(ast: t.File): Imports {
  const imports: Imports = { namespaces: new Map(), named: new Map() };
  const addNamed = (local: string, module: ModuleKey, imported: string) => {
    if (imported === 'promises' || imported === 'default') imports.namespaces.set(local, module);
    else imports.named.set(local, { module, imported });
  };
  traverse(ast, {
    ImportDeclaration(path) {
      const module = MODULE_SOURCES[path.node.source.value];
      if (!module) return;
      for (const spec of path.node.specifiers) {
        if (spec.type === 'ImportSpecifier') {
          const imported = spec.imported.type === 'Identifier' ? spec.imported.name : spec.imported.value;
          addNamed(spec.local.name, module, imported);
        } else {
          imports.namespaces.set(spec.local.name, module);
        }
      }
    },
    VariableDeclarator(path) {
      const init = path.node.init;
      const id = path.node.id;
      // const cp = require('child_process') / const { exec } = require('child_process')
      const direct = requireSource(init);
      // const exec = require('child_process').exec
      const viaMember =
        init?.type === 'MemberExpression' && !init.computed && init.property.type === 'Identifier'
          ? requireSource(init.object)
          : null;
      const source = direct ?? viaMember;
      const module = source ? MODULE_SOURCES[source] : undefined;
      if (!module) return;
      if (direct && id.type === 'Identifier') imports.namespaces.set(id.name, module);
      else if (direct && id.type === 'ObjectPattern') {
        for (const prop of id.properties) {
          if (prop.type === 'ObjectProperty' && prop.key.type === 'Identifier' && prop.value.type === 'Identifier') {
            addNamed(prop.value.name, module, prop.key.name);
          }
        }
      } else if (
        viaMember &&
        id.type === 'Identifier' &&
        init?.type === 'MemberExpression' &&
        init.property.type === 'Identifier'
      ) {
        addNamed(id.name, module, init.property.name);
      }
    },
  });
  return imports;
}

function isExplicitForeignImport(path: AnyPath, name: string): boolean {
  const binding = path.scope.getBinding(name);
  if (!binding) return false;
  if (binding.kind === 'module') return true;
  const decl = binding.path as AnyPath;
  return decl.isVariableDeclarator() && requireSource((decl.node as t.VariableDeclarator).init) !== null;
}

/** (x as T)·x!·(x) 처럼 타입 표기만 덧붙인 식의 알맹이 */
function unwrapNode(node: t.Node | null | undefined): t.Node | null {
  let current = node ?? null;
  while (
    current &&
    (current.type === 'TSAsExpression' ||
      current.type === 'TSSatisfiesExpression' ||
      current.type === 'TSNonNullExpression' ||
      current.type === 'TSTypeAssertion' ||
      current.type === 'TypeCastExpression' ||
      current.type === 'ParenthesizedExpression')
  ) {
    current = current.expression;
  }
  return current;
}

function resolveCallee(path: AnyPath, imports: Imports): Callee {
  // (jws.verify as (…) => boolean)(token, key) 처럼 형 변환한 함수 호출도 원래 함수로 본다.
  const callee = unwrapNode((path.node as t.CallExpression | t.NewExpression).callee as t.Node) as t.Node;
  if (callee.type === 'Identifier') {
    const named = imports.named.get(callee.name);
    if (named) return { module: named.module, fn: named.imported, root: callee.name };
    const ns = imports.namespaces.get(callee.name);
    if (ns) return { module: ns, fn: 'default', root: callee.name };
    // hasBinding 은 eval·Function 같은 내장 전역도 true 로 보므로 getBinding 으로 지역 선언만 확인한다.
    if (!path.scope.getBinding(callee.name)) return { module: 'global', fn: callee.name, root: callee.name };
    return { module: null, fn: callee.name, root: callee.name };
  }
  if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') {
    const prop = callee.property;
    const fn =
      !callee.computed && prop.type === 'Identifier' ? prop.name : prop.type === 'StringLiteral' ? prop.value : '';
    // require('child_process').exec(...)
    let base: t.Node = callee.object;
    while (base.type === 'MemberExpression') base = base.object;
    const inlineSource = requireSource(base);
    if (inlineSource) return { module: MODULE_SOURCES[inlineSource] ?? null, fn, root: null };

    const root = rootName(callee);
    if (!root) return { module: null, fn, root: null };
    const ns = imports.namespaces.get(root) ?? imports.named.get(root)?.module;
    if (ns) return { module: ns, fn, root };
    if (root === 'window' || root === 'globalThis') {
      const chain = memberChain(callee);
      if (chain?.length === 2) return { module: 'global', fn, root };
    }
    const conventional = CONVENTIONAL_NAMES[root];
    if (conventional && !isExplicitForeignImport(path, root)) return { module: conventional, fn, root };
    return { module: null, fn, root };
  }
  return { module: null, fn: '', root: null };
}

// ── 공통 헬퍼 ────────────────────────────────────────────

const RESPONSE_OBJECTS = new Set(['res', 'response', 'reply', 'resp']);
const SQL_METHODS = new Set([
  'query',
  'execute',
  'raw',
  '$queryRawUnsafe',
  '$executeRawUnsafe',
  'unsafe',
  'whereRaw',
  'orWhereRaw',
  'havingRaw',
  'orderByRaw',
  'joinRaw',
]);
/** SQL 키워드가 보일 때만 검사하는 범용 메서드 (sqlite: db.all/get/run/exec) */
const SQL_KEYWORD_METHODS = new Set(['all', 'get', 'run', 'exec', 'prepare']);
const SQL_PATTERN =
  /\b(?:select\s[\s\S]*\bfrom|insert\s+into|update\s+\S+\s+set|delete\s+from|where\s|order\s+by|values\s*\()/i;
const FS_PATH_FUNCTIONS = new Set([
  'readFile',
  'readFileSync',
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
  'createReadStream',
  'createWriteStream',
  'unlink',
  'unlinkSync',
  'rm',
  'rmSync',
  'rmdir',
  'readdir',
  'readdirSync',
  'stat',
  'statSync',
  'lstat',
  'access',
  'accessSync',
  'open',
  'openSync',
  'copyFile',
  'copyFileSync',
  'rename',
  'renameSync',
  'mkdir',
  'existsSync',
  'readlink',
  'opendir',
  'outputFile',
  'remove',
]);
const SHELL_PROGRAMS = new Set(['sh', 'bash', 'zsh', 'dash', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh']);
const HTTP_CLIENT_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request', 'stream']);
const WEAK_HASHES = new Set(['md5', 'md4', 'md2', 'sha1', 'sha-1', 'rsa-md5', 'rsa-sha1', 'ripemd', 'ripemd160']);
const WEAK_CIPHER = /(?:^des|^rc2|^rc4|^bf-|^blowfish|^cast|-ecb$|^id-aes\d+-wrap)/i;

function propName(node: t.Node): string | null {
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'StringLiteral') return node.value;
  return null;
}

function objectProp(node: t.Node | null | undefined, name: string): t.Node | null {
  if (node?.type !== 'ObjectExpression') return null;
  for (const prop of node.properties) {
    if (prop.type === 'ObjectProperty' && !prop.computed && propName(prop.key) === name) return prop.value;
  }
  return null;
}

function objectPropPath(path: AnyPath | undefined, name: string): AnyPath | null {
  if (!path?.isObjectExpression()) return null;
  for (const prop of path.get('properties') as AnyPath[]) {
    if (prop.isObjectProperty() && !prop.node.computed && propName(prop.node.key) === name) {
      return prop.get('value') as AnyPath;
    }
  }
  return null;
}

const isTrue = (node: t.Node | null) => node?.type === 'BooleanLiteral' && node.value;
const literalValue = (node: t.Node | null | undefined): string | null =>
  node?.type === 'StringLiteral'
    ? node.value
    : node?.type === 'TemplateLiteral' && node.expressions.length === 0
      ? (node.quasis[0]?.value.cooked ?? '')
      : null;

/** 대입하면 링크·폼 이동 주소가 되는 DOM 속성 (img.src 처럼 스크립트가 실행되지 않는 곳은 제외) */
const URL_PROPERTIES = new Set(['href', 'action', 'formAction']);
const URL_ATTRIBUTE_NAMES = new Set(['href', 'action', 'formaction', 'xlink:href']);

/** location.href·document.URL 처럼 현재 페이지 주소 전체 (http(s) 로 시작하므로 javascript: 가 될 수 없다) */
function isCurrentPageUrl(node: t.Node | null | undefined): boolean {
  const chain = memberChain(node);
  if (!chain) return false;
  const last = chain[chain.length - 1] ?? '';
  if (chain.length === 2 && chain[0] === 'document') return ['URL', 'documentURI', 'baseURI'].includes(last);
  const i = chain.indexOf('location');
  return (
    i >= 0 && (i === chain.length - 1 || (i === chain.length - 2 && ['href', 'origin', 'pathname'].includes(last)))
  );
}

function arrayHasLiteral(node: t.Node | null, value: string): boolean {
  return (
    node?.type === 'ArrayExpression' &&
    node.elements.some((el) => el?.type === 'StringLiteral' && el.value.toLowerCase() === value)
  );
}

// ── 분석기 ────────────────────────────────────────────────

class FileAnalyzer {
  readonly findings: Finding[] = [];
  private readonly tracker = new TaintTracker();
  private readonly secretLines: Set<number>;

  constructor(
    private readonly imports: Imports,
    secretLines: Set<number>,
    /** false 면 이름 기반 시크릿(password = '…')을 보지 않는다 (테스트·번역 파일) */
    private readonly namedSecrets: boolean,
  ) {
    this.secretLines = secretLines;
  }

  add(rule: RuleCode, node: t.Node, confidence: Confidence, message: string): void {
    const loc = node.loc;
    if (!loc) return;
    this.findings.push({
      ruleCode: rule,
      severity: getRule(rule).severity,
      startLine: loc.start.line,
      endLine: loc.end.line,
      startCol: loc.start.column + 1,
      endCol: loc.end.column + 1,
      confidence,
      message,
    });
  }

  private tainted(path: AnyPath | null | undefined): boolean {
    return this.tracker.isTainted(path);
  }

  /** 템플릿·결합 문자열이거나 req.query.x 처럼 원시값까지 내려간 입력인지 (객체 통째 전달 제외) */
  private taintedString(path: AnyPath | null | undefined): boolean {
    if (!path?.node || !this.tainted(path)) return false;
    const segments = stringSegments(path);
    if (segments && dynamicPaths(segments).some((p) => this.tainted(p))) return true;
    const chain = memberChain(path.node);
    if (chain) return chain.length >= 3 || chain[0] === 'location';
    return path.isIdentifier() || path.isCallExpression();
  }

  call(path: AnyPath): void {
    const callee = resolveCallee(path, this.imports);
    const args = path.get('arguments') as AnyPath[];
    this.checkSql(path, callee, args);
    this.checkCommand(path, callee, args);
    this.checkXssCall(path, callee, args);
    this.checkPath(path, callee, args);
    this.checkSsrf(path, callee, args);
    this.checkCrypto(path, callee, args);
    this.checkDeserialization(path, callee, args);
    this.checkCorsCall(path, callee, args);
    this.checkJwt(path, callee, args);
    this.checkRedirectCall(path, callee, args);
    this.checkEvalCall(path, callee, args);
  }

  // VS-SQLI
  private checkSql(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    const keywordOnly = SQL_KEYWORD_METHODS.has(callee.fn);
    if (!SQL_METHODS.has(callee.fn) && !keywordOnly) return;
    if (callee.module === 'child_process' || callee.module === 'shelljs' || callee.module === 'global') return;
    const calleeNode = (path.node as t.CallExpression).callee;
    if (calleeNode.type !== 'MemberExpression' && calleeNode.type !== 'OptionalMemberExpression') return;
    const arg = args[0];
    if (!arg?.node || arg.isTaggedTemplateExpression() || isStaticValue(arg)) return;

    const segments = stringSegments(arg);
    if (segments) {
      const dynamic = dynamicPaths(segments).filter((p) => !isStaticValue(p) && !isNumericSafe(p));
      if (dynamic.length === 0) return;
      const looksSql = SQL_PATTERN.test(staticText(segments));
      const tainted = dynamic.some((p) => this.tainted(p));
      if (!looksSql && (keywordOnly || !tainted)) return;
      this.add(
        'VS-SQLI',
        path.node,
        tainted ? 'HIGH' : 'MEDIUM',
        tainted
          ? `사용자 입력이 SQL 문자열에 직접 결합되어 ${callee.fn}()로 실행됩니다.`
          : `문자열 결합으로 만든 동적 SQL 이 ${callee.fn}()로 실행됩니다. 바인딩 파라미터를 사용하세요.`,
      );
      return;
    }
    if (!keywordOnly && this.tainted(arg)) {
      this.add('VS-SQLI', path.node, 'HIGH', `사용자 입력이 SQL 문으로 ${callee.fn}()에 그대로 전달됩니다.`);
    }
  }

  // VS-CMDI
  private checkCommand(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    if (callee.module !== 'child_process' && callee.module !== 'shelljs') return;
    const command = args[0];
    if (!command?.node) return;
    if (callee.fn === 'exec' || callee.fn === 'execSync') {
      if (isStaticValue(command)) return;
      const tainted = this.tainted(command);
      this.add(
        'VS-CMDI',
        path.node,
        tainted ? 'HIGH' : 'MEDIUM',
        tainted
          ? `사용자 입력이 셸 명령 문자열로 ${callee.fn}()에 전달됩니다.`
          : `동적으로 만든 셸 명령을 ${callee.fn}()로 실행합니다. execFile/spawn 의 인자 배열을 사용하세요.`,
      );
      return;
    }
    if (['spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork'].includes(callee.fn)) {
      const options = args.find((a) => a.isObjectExpression());
      const program = literalValue(command.node)?.split(/[\\/]/).pop()?.toLowerCase() ?? '';
      // spawn('sh', ['-c', input]) 은 shell: true 와 같다.
      const shell = isTrue(objectProp(options?.node, 'shell')) || SHELL_PROGRAMS.has(program);
      if (this.tainted(command)) {
        this.add('VS-CMDI', path.node, 'HIGH', `실행할 프로그램 경로가 사용자 입력으로 결정됩니다 (${callee.fn}).`);
      } else if (shell && args.slice(0, 2).some((a) => a.node && !a.isObjectExpression() && !isStaticValue(a))) {
        const tainted = args.slice(0, 2).some((a) => this.tainted(a));
        this.add(
          'VS-CMDI',
          path.node,
          tainted ? 'HIGH' : 'MEDIUM',
          `shell: true 옵션으로 동적 인자를 셸에서 실행합니다 (${callee.fn}).`,
        );
      }
    }
  }

  // VS-XSS (호출형)
  private checkXssCall(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    const root = callee.root;
    const arg = args[0];
    if (root && RESPONSE_OBJECTS.has(root) && ['send', 'write', 'end'].includes(callee.fn)) {
      if (this.taintedString(arg)) {
        this.add(
          'VS-XSS',
          path.node,
          'HIGH',
          `사용자 입력이 이스케이프 없이 HTTP 응답(${root}.${callee.fn})으로 출력됩니다.`,
        );
      }
      return;
    }
    if (root === 'document' && (callee.fn === 'write' || callee.fn === 'writeln')) {
      if (arg?.node && !isStaticValue(arg) && !isSanitizerCall(arg.node)) {
        this.add(
          'VS-XSS',
          path.node,
          this.tainted(arg) ? 'HIGH' : 'MEDIUM',
          'document.write 로 동적 HTML 을 출력합니다.',
        );
      }
      return;
    }
    // Angular: DomSanitizer.bypassSecurityTrustHtml(x) 는 기본 정화를 끄고 값을 그대로 신뢰한다.
    if (/^bypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)$/.test(callee.fn)) {
      if (arg?.node && !isStaticValue(arg) && !isSanitizerCall(arg.node)) {
        const tainted = this.tainted(arg);
        this.add(
          'VS-XSS',
          path.node,
          tainted ? 'HIGH' : 'MEDIUM',
          `${callee.fn} 로 Angular 의 HTML 정화를 끄고 ${tainted ? '사용자 입력' : '동적 값'}을 그대로 신뢰합니다.`,
        );
      }
      return;
    }
    // el.setAttribute('onclick' | 'srcdoc' | 'href', x), $(el).attr(...)
    if ((callee.fn === 'setAttribute' || callee.fn === 'attr') && args.length >= 2) {
      const name = literalValue(arg?.node)?.toLowerCase() ?? '';
      const value = args[1];
      if (!value?.node || isStaticValue(value) || isSanitizerCall(value.node)) return;
      if (/^on[a-z]+$/.test(name) || name === 'srcdoc') {
        const tainted = this.tainted(value);
        this.add(
          'VS-XSS',
          path.node,
          tainted ? 'HIGH' : 'MEDIUM',
          name === 'srcdoc'
            ? `iframe srcdoc 에 ${tainted ? '사용자 입력' : '동적 값'}으로 만든 HTML 을 넣습니다.`
            : `${name} 이벤트 속성에 ${tainted ? '사용자 입력' : '동적 값'}으로 만든 코드를 넣습니다. addEventListener 를 사용하세요.`,
        );
      } else if (URL_ATTRIBUTE_NAMES.has(name) && this.isScriptableUrl(value)) {
        this.add(
          'VS-XSS',
          path.node,
          'HIGH',
          `${name} 속성에 사용자 입력 URL 을 넣어 javascript: URL 로 스크립트가 실행될 수 있습니다.`,
        );
      }
      return;
    }
    if (callee.fn === 'insertAdjacentHTML') {
      const html = args[1];
      if (html?.node && !isStaticValue(html) && !isSanitizerCall(html.node)) {
        this.add(
          'VS-XSS',
          path.node,
          this.tainted(html) ? 'HIGH' : 'MEDIUM',
          'insertAdjacentHTML 로 동적 HTML 을 삽입합니다.',
        );
      }
      return;
    }
    if (callee.fn === 'html' && arg?.node && this.tainted(arg)) {
      this.add('VS-XSS', path.node, 'HIGH', '사용자 입력을 .html() 로 DOM 에 삽입합니다.');
    }
  }

  // VS-XSS / VS-REDIRECT (대입형)
  assignment(path: AnyPath): void {
    const node = path.node as t.AssignmentExpression;
    if (node.operator !== '=' && node.operator !== '+=') return;
    const left = node.left;
    const right = path.get('right') as AnyPath;
    const chain = memberChain(left);
    // document.getElementById('x').innerHTML 처럼 체인이 호출로 시작해도 마지막 속성은 확인한다.
    const last = propertyName(left) ?? chain?.[chain.length - 1];

    if (last === 'innerHTML' || last === 'outerHTML' || last === 'srcdoc') {
      if (isStaticValue(right) || isSanitizerCall(right.node)) return;
      const tainted = this.tainted(right);
      this.add(
        'VS-XSS',
        node,
        tainted ? 'HIGH' : 'MEDIUM',
        `${last} 에 ${tainted ? '사용자 입력' : '동적 값'}을 그대로 대입합니다.`,
      );
      return;
    }
    if (chain && chain[0] === 'ctx' && last === 'body' && this.taintedString(right)) {
      this.add('VS-XSS', node, 'HIGH', '사용자 입력이 이스케이프 없이 응답 본문(ctx.body)으로 출력됩니다.');
      return;
    }
    // window.location = x, location.href = x
    const isLocation =
      chain &&
      ((chain.length === 1 && chain[0] === 'location') ||
        (chain[chain.length - 1] === 'location' && ['window', 'document', 'self', 'top'].includes(chain[0] ?? '')) ||
        (last === 'href' && chain.includes('location')));
    if (isLocation && this.tainted(right) && !this.isSafeRelativePath(right)) {
      this.add(
        'VS-REDIRECT',
        node,
        'HIGH',
        'URL 파라미터 값으로 페이지를 이동시켜 외부 사이트로 리다이렉트될 수 있습니다.',
      );
      return;
    }
    // link.href = x: 'javascript:…' 가 들어가면 클릭할 때 스크립트가 실행된다.
    if (!isLocation && last && URL_PROPERTIES.has(last) && this.isScriptableUrl(right)) {
      this.add(
        'VS-XSS',
        node,
        'HIGH',
        `${last} 에 사용자 입력 URL 을 넣어 javascript: URL 로 스크립트가 실행될 수 있습니다.`,
      );
      return;
    }
    // obj.password = 'literal'
    if (last && SENSITIVE_NAME.test(last)) this.secretLiteral(last, right);
  }

  // VS-XSS (JSX)
  jsxAttribute(path: AnyPath): void {
    const node = path.node as t.JSXAttribute;
    if (node.name.type !== 'JSXIdentifier' || node.name.name !== 'dangerouslySetInnerHTML') return;
    if (node.value?.type !== 'JSXExpressionContainer') return;
    const container = path.get('value') as AnyPath;
    const html = objectPropPath(container.get('expression') as AnyPath, '__html');
    if (!html?.node || isStaticValue(html) || isSanitizerCall(html.node)) return;
    const tainted = this.tainted(html);
    this.add(
      'VS-XSS',
      node,
      tainted ? 'HIGH' : 'MEDIUM',
      `dangerouslySetInnerHTML 에 ${tainted ? '사용자 입력' : '정화되지 않은 값'}을 넣습니다. DOMPurify 등으로 정화하세요.`,
    );
  }

  // VS-PATH
  private checkPath(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    const target = args[0];
    if (!target?.node) return;
    if (callee.module === 'fs' && FS_PATH_FUNCTIONS.has(callee.fn)) {
      if (this.tainted(target)) {
        this.add('VS-PATH', path.node, 'HIGH', `사용자 입력으로 만든 경로를 fs.${callee.fn}()에 사용합니다.`);
      }
      return;
    }
    if (callee.root && RESPONSE_OBJECTS.has(callee.root) && ['sendFile', 'download'].includes(callee.fn)) {
      const options = args.find((a, i) => i > 0 && a.isObjectExpression());
      if (objectProp(options?.node, 'root')) return;
      if (this.tainted(target)) {
        this.add('VS-PATH', path.node, 'HIGH', `사용자 입력으로 만든 경로의 파일을 ${callee.fn}()로 응답합니다.`);
      }
    }
  }

  private hasFixedOrigin(path: AnyPath): boolean {
    const segments = stringSegments(path);
    if (!segments) return false;
    return /^https?:\/\/[^/?#\s]+[/?#]/i.test(leadingStatic(segments));
  }

  // VS-SSRF
  private checkSsrf(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    const { module, fn } = callee;
    let urlIndex = -1;
    if (module === 'global' && fn === 'fetch') urlIndex = 0;
    else if (module === 'node-fetch' && ['default', 'fetch', 'request'].includes(fn)) urlIndex = 0;
    else if (
      (module === 'axios' || module === 'got' || module === 'request') &&
      (fn === 'default' || HTTP_CLIENT_METHODS.has(fn))
    )
      urlIndex = 0;
    else if (module === 'http' && (fn === 'get' || fn === 'request')) urlIndex = 0;
    else if (module === 'superagent' && HTTP_CLIENT_METHODS.has(fn)) urlIndex = 0;
    else if (module === 'needle') urlIndex = fn === 'default' || fn === 'request' ? 1 : 0;
    if (urlIndex < 0) return;

    let url: AnyPath | null | undefined = args[urlIndex];
    if (url?.isObjectExpression()) url = objectPropPath(url, 'url') ?? objectPropPath(url, 'uri');
    if (!url?.node || !this.tainted(url) || this.hasFixedOrigin(url)) return;
    this.add(
      'VS-SSRF',
      path.node,
      'HIGH',
      '사용자가 지정한 URL 로 서버가 요청을 보냅니다. 호스트 허용 목록으로 검증하세요.',
    );
  }

  // VS-CRYPTO
  private checkCrypto(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    const { module, fn } = callee;
    const first = literalValue(args[0]?.node)?.toLowerCase() ?? null;
    if (module === 'crypto' || (module === 'global' && fn === 'digest') || fn === 'digest') {
      if ((fn === 'createHash' || fn === 'createHmac') && first && WEAK_HASHES.has(first)) {
        if (fn === 'createHmac' && first.includes('sha1')) return;
        this.add('VS-CRYPTO', path.node, 'MEDIUM', `취약한 해시 알고리즘 ${first.toUpperCase()} 을(를) 사용합니다.`);
      } else if (fn === 'createCipher' || fn === 'createDecipher') {
        this.add(
          'VS-CRYPTO',
          path.node,
          'MEDIUM',
          `${fn} 는 IV 없이 키를 유도하는 폐기된 API 입니다. createCipheriv + AES-GCM 을 사용하세요.`,
        );
      } else if ((fn === 'createCipheriv' || fn === 'createDecipheriv') && first && WEAK_CIPHER.test(first)) {
        this.add('VS-CRYPTO', path.node, 'MEDIUM', `취약한 암호 알고리즘/모드 ${first} 를 사용합니다.`);
      } else if (fn === 'digest' && first && WEAK_HASHES.has(first)) {
        this.add(
          'VS-CRYPTO',
          path.node,
          'MEDIUM',
          `WebCrypto digest 에 취약한 해시 ${first.toUpperCase()} 를 사용합니다.`,
        );
      }
      return;
    }
    if (module === 'crypto-js' && ['MD5', 'SHA1', 'DES', 'TripleDES', 'RC4', 'RC4Drop'].includes(fn)) {
      this.add('VS-CRYPTO', path.node, 'MEDIUM', `crypto-js 의 취약한 알고리즘 ${fn} 를 사용합니다.`);
      return;
    }
    if ((module === 'md5' || module === 'sha1') && fn === 'default') {
      this.add('VS-CRYPTO', path.node, 'MEDIUM', `취약한 해시 함수(${module})를 사용합니다.`);
    }
  }

  // VS-DESER
  private checkDeserialization(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    const { module, fn } = callee;
    const input = args[0];
    if (!input?.node) return;
    if (module === 'node-serialize' && ['unserialize', 'deserialize', 'deepDeserialize'].includes(fn)) {
      if (isStaticValue(input)) return;
      const tainted = this.tainted(input);
      this.add(
        'VS-DESER',
        path.node,
        tainted ? 'HIGH' : 'MEDIUM',
        `함수까지 복원하는 ${fn}() 로 ${tainted ? '사용자 입력' : '외부 데이터'}을 역직렬화합니다.`,
      );
      return;
    }
    if (module === 'js-yaml') {
      const schema = objectProp(args[1]?.node, 'schema');
      const fullSchema =
        !!schema && /FULL|DEFAULT_FULL|unsafe/i.test(memberChain(schema)?.join('.') ?? propName(schema) ?? '');
      if (fn === 'unsafeLoad' || (fn === 'load' && fullSchema)) {
        this.add(
          'VS-DESER',
          path.node,
          this.tainted(input) ? 'HIGH' : 'MEDIUM',
          'JS 타입을 허용하는 YAML 스키마로 역직렬화합니다. 안전 스키마를 사용하세요.',
        );
      }
      return;
    }
    if (module === 'v8' && fn === 'deserialize' && this.tainted(input)) {
      this.add('VS-DESER', path.node, 'HIGH', '사용자 입력을 v8.deserialize 로 역직렬화합니다.');
    }
  }

  // VS-CORS (호출형)
  private checkCorsCall(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    const report = (options: t.Node | null | undefined, node: t.Node) => {
      if (!options) {
        this.add('VS-CORS', node, 'MEDIUM', 'CORS 를 옵션 없이 등록해 모든 출처(*)를 허용합니다.');
        return;
      }
      const origin = objectProp(options, 'origin');
      const credentials = isTrue(objectProp(options, 'credentials'));
      if (literalValue(origin) === '*') {
        this.add('VS-CORS', node, 'MEDIUM', 'CORS origin 을 * 로 설정해 모든 출처를 허용합니다.');
      } else if (isTrue(origin)) {
        this.add(
          'VS-CORS',
          node,
          credentials ? 'HIGH' : 'MEDIUM',
          `CORS origin: true 로 요청 Origin 을 그대로 반사합니다${credentials ? ' (credentials 포함)' : ''}.`,
        );
      }
    };
    // cors(), cors({...})
    if (callee.module === 'cors' && callee.fn === 'default') {
      report(args[0]?.node, path.node);
      return;
    }
    // app.register(cors, {...})
    if (callee.fn === 'register') {
      const plugin = args[0]?.node;
      if (plugin?.type === 'Identifier' && this.imports.namespaces.get(plugin.name) === 'cors')
        report(args[1]?.node, path.node);
      return;
    }
    // res.setHeader('Access-Control-Allow-Origin', '*')
    if (['setHeader', 'header', 'set', 'append'].includes(callee.fn)) {
      const name = literalValue(args[0]?.node)?.toLowerCase();
      if (name !== 'access-control-allow-origin') return;
      const value = args[1];
      if (literalValue(value?.node) === '*') {
        this.add('VS-CORS', path.node, 'MEDIUM', 'Access-Control-Allow-Origin 헤더를 * 로 설정합니다.');
      } else if (value?.node && this.tainted(value)) {
        this.add(
          'VS-CORS',
          path.node,
          'HIGH',
          '요청의 Origin 값을 검증 없이 Access-Control-Allow-Origin 에 반사합니다.',
        );
      }
    }
  }

  // VS-CORS (객체 리터럴: writeHead/headers 설정)
  objectProperty(path: AnyPath): void {
    const node = path.node as t.ObjectProperty;
    if (node.computed) return;
    const key = propName(node.key);
    if (!key) return;
    // swig·nunjucks { autoescape: false }, Handlebars { noEscape: true }
    if (
      (key === 'autoescape' && node.value.type === 'BooleanLiteral' && !node.value.value) ||
      (key === 'noEscape' && isTrue(node.value))
    ) {
      this.add(
        'VS-XSS',
        node,
        'MEDIUM',
        '템플릿 엔진의 자동 이스케이프를 꺼서 템플릿에 넣는 모든 값이 HTML 로 해석됩니다.',
      );
      return;
    }
    if (key.toLowerCase() === 'access-control-allow-origin' && literalValue(node.value) === '*') {
      this.add('VS-CORS', node, 'MEDIUM', 'Access-Control-Allow-Origin 헤더를 * 로 설정합니다.');
      return;
    }
    // Next.js headers(): { key: 'Access-Control-Allow-Origin', value: '*' }
    if (key === 'value' && literalValue(node.value) === '*') {
      const parent = path.parentPath?.node;
      const headerName = literalValue(objectProp(parent, 'key'));
      if (headerName?.toLowerCase() === 'access-control-allow-origin') {
        this.add('VS-CORS', node, 'MEDIUM', 'Access-Control-Allow-Origin 헤더를 * 로 설정합니다.');
      }
      return;
    }
    if (SENSITIVE_NAME.test(key)) this.secretLiteral(key, path.get('value') as AnyPath);
  }

  /** 변수·속성 이름 (publicKey, config.jwt.publicKey → 'publicKey') */
  private nameOf(node: t.Node | null | undefined): string {
    const inner = unwrapNode(node);
    if (inner?.type === 'Identifier') return inner.name;
    return propertyName(inner) ?? '';
  }

  // VS-JWT
  private checkJwt(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    const { module, fn } = callee;
    if (module === 'jose' && fn === 'decodeJwt') {
      this.add(
        'VS-JWT',
        path.node,
        'MEDIUM',
        'decodeJwt 는 서명을 검증하지 않습니다. 인증에는 jwtVerify 를 사용하세요.',
      );
      return;
    }
    // express-jwt 6 이상은 algorithms 가 필수다. 없으면 구버전으로 none·알고리즘 혼동 토큰을 통과시킬 수 있다.
    if (module === 'express-jwt' && ['default', 'expressjwt', 'jwt'].includes(fn)) {
      const options = unwrapNode(args[0]?.node);
      const algorithms = objectProp(options, 'algorithms');
      if (options?.type === 'ObjectExpression' && (!algorithms || arrayHasLiteral(algorithms, 'none'))) {
        this.add(
          'VS-JWT',
          path.node,
          'HIGH',
          algorithms
            ? "express-jwt 가 'none' 알고리즘을 허용합니다."
            : 'express-jwt 에 algorithms 를 지정하지 않아 none·알고리즘 혼동 공격으로 위조 토큰이 통과될 수 있습니다.',
        );
      }
      return;
    }
    // jws.verify(토큰, 키): 알고리즘을 토큰 헤더에 맡기는 구버전 사용법 (jws.verify(토큰, 'RS256', 키) 가 안전)
    if (module === 'jws' && fn === 'verify' && args.length === 2) {
      this.add(
        'VS-JWT',
        path.node,
        'MEDIUM',
        "jws.verify 에 알고리즘을 지정하지 않았습니다. jws.verify(토큰, 'RS256', 키) 처럼 고정하세요.",
      );
      return;
    }
    if (module !== 'jsonwebtoken') return;
    if (fn === 'decode') {
      this.add(
        'VS-JWT',
        path.node,
        'MEDIUM',
        'jwt.decode 는 서명을 검증하지 않습니다. 인증에는 jwt.verify 를 사용하세요.',
      );
      return;
    }
    if (fn === 'verify') {
      const options = args[2]?.node;
      const key = args[1]?.node;
      if (arrayHasLiteral(objectProp(options, 'algorithms'), 'none')) {
        this.add('VS-JWT', path.node, 'HIGH', "jwt.verify 가 'none' 알고리즘을 허용해 서명 없는 토큰을 통과시킵니다.");
      } else if (isTrue(objectProp(options, 'ignoreExpiration'))) {
        this.add('VS-JWT', path.node, 'MEDIUM', 'ignoreExpiration: true 로 만료된 토큰을 허용합니다.');
      } else if (key && (key.type === 'NullLiteral' || literalValue(key) === '')) {
        this.add('VS-JWT', path.node, 'HIGH', '빈 키로 JWT 를 검증합니다.');
      } else if (!objectProp(options, 'algorithms') && /public|pubkey|cert/i.test(this.nameOf(key))) {
        this.add(
          'VS-JWT',
          path.node,
          'MEDIUM',
          '공개 키로 검증하면서 algorithms 를 지정하지 않아 RS256↔HS256 알고리즘 혼동 공격에 노출될 수 있습니다.',
        );
      }
      return;
    }
    if (fn === 'sign' && literalValue(objectProp(args[2]?.node, 'algorithm'))?.toLowerCase() === 'none') {
      this.add('VS-JWT', path.node, 'HIGH', "'none' 알고리즘으로 서명 없는 JWT 를 발급합니다.");
    }
  }

  /**
   * 사용자 입력이 링크 주소의 맨 앞(스킴)을 정할 수 있어 'javascript:…' 가 될 수 있는지.
   * 'post.html?id=' + id · '/posts/' + id · 'https://…' 처럼 앞부분이 고정이거나, 검증 조건으로 감쌌거나,
   * location.href 처럼 현재 페이지 주소 전체면 안전하다.
   */
  private isScriptableUrl(path: AnyPath): boolean {
    if (!this.tainted(path) || isCurrentPageUrl(path.node) || isGuardedConditional(path)) return false;
    const segments = stringSegments(path);
    if (!segments) return true;
    const prefix = leadingStatic(segments).trimStart();
    return !/[/?#:]/.test(prefix) || /^javascript:/i.test(prefix);
  }

  /** '/users/1' 처럼 고정된 같은 사이트 경로로 시작하거나 검증 조건으로 감싼 값인지 (//evil.com 제외) */
  private isSafeRelativePath(path: AnyPath): boolean {
    if (isGuardedConditional(path)) return true;
    const segments = stringSegments(path);
    if (!segments) return false;
    const prefix = leadingStatic(segments);
    return prefix.length >= 2 && prefix.startsWith('/') && prefix[1] !== '/' && prefix[1] !== '\\';
  }

  // VS-REDIRECT (호출형)
  private checkRedirectCall(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    const { fn, root } = callee;
    if (
      fn === 'redirect' &&
      root &&
      (RESPONSE_OBJECTS.has(root) || root === 'ctx' || root === 'NextResponse' || root === 'h')
    ) {
      const target = args[args.length - 1];
      if (target?.node && this.tainted(target) && !this.isSafeRelativePath(target)) {
        this.add('VS-REDIRECT', path.node, 'HIGH', '검증하지 않은 사용자 입력 URL 로 리다이렉트합니다.');
      }
      return;
    }
    if (['setHeader', 'header', 'set'].includes(fn) && literalValue(args[0]?.node)?.toLowerCase() === 'location') {
      const target = args[1];
      if (target?.node && this.tainted(target) && !this.isSafeRelativePath(target)) {
        this.add('VS-REDIRECT', path.node, 'HIGH', 'Location 헤더에 검증하지 않은 사용자 입력을 넣습니다.');
      }
      return;
    }
    if (fn === 'writeHead') {
      const location = objectPropPath(
        args.find((a) => a.isObjectExpression()),
        'Location',
      );
      if (location?.node && this.tainted(location) && !this.isSafeRelativePath(location)) {
        this.add('VS-REDIRECT', path.node, 'HIGH', 'Location 헤더에 검증하지 않은 사용자 입력을 넣습니다.');
      }
      return;
    }
    const isLocationApi =
      (fn === 'assign' || fn === 'replace') &&
      rootName((path.node as t.CallExpression).callee) !== null &&
      (memberChain((path.node as t.CallExpression).callee)?.includes('location') ?? false);
    const isRouter = (fn === 'push' || fn === 'replace') && (root === 'router' || root === 'navigate');
    const isWindowOpen = fn === 'open' && (root === 'window' || callee.module === 'global');
    if (isLocationApi || isRouter || isWindowOpen) {
      const target = args[0];
      if (target?.node && this.tainted(target) && !this.isSafeRelativePath(target)) {
        this.add(
          'VS-REDIRECT',
          path.node,
          'HIGH',
          'URL 파라미터 값으로 페이지를 이동시켜 외부 사이트로 리다이렉트될 수 있습니다.',
        );
      }
    }
  }

  // VS-EVAL
  private checkEvalCall(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    const { module, fn } = callee;
    const code = args[0];
    if (module === 'global' && (fn === 'eval' || fn === 'Function')) {
      const body = fn === 'Function' ? args[args.length - 1] : code;
      if (body?.node && !isStaticValue(body)) {
        const tainted = this.tainted(body);
        this.add(
          'VS-EVAL',
          path.node,
          tainted ? 'HIGH' : 'MEDIUM',
          `${fn}() 로 ${tainted ? '사용자 입력' : '동적 문자열'}을 코드로 실행합니다.`,
        );
      }
      return;
    }
    if (module === 'global' && ['setTimeout', 'setInterval', 'setImmediate'].includes(fn)) {
      if (!code?.node) return;
      const isStringCode = code.isTemplateLiteral() || (code.isBinaryExpression() && code.node.operator === '+');
      if ((isStringCode && !isStaticValue(code)) || (this.tainted(code) && !code.isFunction())) {
        this.add(
          'VS-EVAL',
          path.node,
          this.tainted(code) ? 'HIGH' : 'MEDIUM',
          `${fn}() 에 문자열 코드를 전달해 eval 처럼 실행됩니다.`,
        );
      }
      return;
    }
    if (module === 'vm' && ['runInNewContext', 'runInContext', 'runInThisContext', 'compileFunction'].includes(fn)) {
      if (code?.node && !isStaticValue(code)) {
        this.add(
          'VS-EVAL',
          path.node,
          this.tainted(code) ? 'HIGH' : 'MEDIUM',
          `vm.${fn}() 로 동적 코드를 실행합니다. vm 은 보안 경계가 아닙니다.`,
        );
      }
    }
  }

  newExpression(path: AnyPath): void {
    const node = path.node as t.NewExpression;
    const args = path.get('arguments') as AnyPath[];
    const body = args[args.length - 1];
    const chain = memberChain(node.callee) ?? (node.callee.type === 'Identifier' ? [node.callee.name] : null);
    const isFunction =
      node.callee.type === 'Identifier' && node.callee.name === 'Function' && !path.scope.getBinding('Function');
    const isVmScript = chain?.join('.') === 'vm.Script' || resolveCallee(path, this.imports).module === 'vm';
    if (!(isFunction || isVmScript)) return;
    const code = isFunction ? body : args[0];
    if (!code?.node || isStaticValue(code)) return;
    const tainted = this.tainted(code);
    this.add(
      'VS-EVAL',
      node,
      tainted ? 'HIGH' : 'MEDIUM',
      `${isFunction ? 'new Function' : 'new vm.Script'} 으로 동적 코드를 실행합니다.`,
    );
  }

  // VS-SECRET (AST: 민감한 이름 = 리터럴)
  secretLiteral(name: string, valuePath: AnyPath | null | undefined): void {
    if (!this.namedSecrets) return;
    const node = valuePath?.node as t.Node | undefined;
    const value = literalValue(node);
    if (!node?.loc || value === null || !isLikelySecretValue(value)) return;
    // { jsonwebtoken: 'jsonwebtoken' } 처럼 값이 키 이름과 같으면 모듈명·식별자 매핑이지 시크릿이 아니다.
    const normalize = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '');
    if (normalize(value) === normalize(name)) return;
    if (this.secretLines.has(node.loc.start.line)) return; // 토큰 패턴으로 이미 탐지
    this.secretLines.add(node.loc.start.line);
    this.add('VS-SECRET', node, 'MEDIUM', `하드코딩된 ${name}: ${maskValue(value)}`);
  }

  variableDeclarator(path: AnyPath): void {
    const node = path.node as t.VariableDeclarator;
    if (node.id.type === 'Identifier' && SENSITIVE_NAME.test(node.id.name)) {
      this.secretLiteral(node.id.name, path.get('init') as AnyPath);
    }
  }

  classProperty(path: AnyPath): void {
    const node = path.node as t.ClassProperty;
    const key = node.computed ? null : propName(node.key);
    if (key && SENSITIVE_NAME.test(key)) this.secretLiteral(key, path.get('value') as AnyPath);
  }

  /** if (password === 'admin1234') 같은 하드코딩된 자격 증명 비교 */
  binaryExpression(path: AnyPath): void {
    const node = path.node as t.BinaryExpression;
    if (!['===', '==', '!==', '!='].includes(node.operator)) return;
    for (const [side, other] of [
      ['left', 'right'],
      ['right', 'left'],
    ] as const) {
      const target = node[side];
      const chain = target.type === 'Identifier' ? [target.name] : memberChain(target);
      const name = chain?.[chain.length - 1];
      if (name && SENSITIVE_NAME.test(name)) this.secretLiteral(name, path.get(other) as AnyPath);
    }
  }
}

function dedupe(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  return findings
    .filter((f) => {
      const key = `${f.ruleCode}:${f.startLine}:${f.startCol ?? 0}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .sort((a, b) => a.startLine - b.startLine || (a.startCol ?? 0) - (b.startCol ?? 0));
}

function secretTokenFindings(content: string, language: Language, namedSecrets: boolean): Finding[] {
  const rule = getRule('VS-SECRET');
  const tokens = scanSecretTokens(content).map((m) => ({ ...m, confidence: 'HIGH' as const }));
  const assignments =
    language === 'text' && namedSecrets
      ? scanSecretAssignmentsText(content).map((m) => ({ ...m, confidence: 'MEDIUM' as const }))
      : [];
  const lines = new Set(tokens.map((m) => m.line));
  return [...tokens, ...assignments.filter((m) => !lines.has(m.line))].map((m) => ({
    ruleCode: 'VS-SECRET' as const,
    severity: rule.severity,
    startLine: m.line,
    endLine: m.line,
    startCol: m.startCol,
    endCol: m.endCol,
    confidence: m.confidence,
    message: `${m.label} 이(가) 소스코드에 하드코딩되어 있습니다.`,
  }));
}

/** 조각 코드(함수 밖 return/await 등)도 받아들이는 Babel 파서 옵션 */
export function parserOptions(path: string, language: Language, errorRecovery: boolean): ParserOptions {
  return {
    sourceType: 'unambiguous',
    errorRecovery,
    allowReturnOutsideFunction: true,
    allowAwaitOutsideFunction: true,
    allowImportExportEverywhere: true,
    allowUndeclaredExports: true,
    plugins: [
      ...(language === 'typescript' ? (['typescript'] as const) : []),
      ...(usesJsx(path) ? (['jsx'] as const) : []),
      'decorators-legacy',
    ],
  };
}

export function analyzeSource(path: string, content: string, language: Language): AnalysisResult {
  // 테스트·번역 파일은 예시 계정·화면 문구가 많아 실제 키 형식(토큰·PEM 등)만 시크릿으로 본다.
  const namedSecrets = !skipsNamedSecrets(path);
  const secretFindings = secretTokenFindings(content, language, namedSecrets);
  const secretLines = new Set(secretFindings.map((f) => f.startLine));
  if (language === 'html') return analyzeHtml(path, content, secretFindings, secretLines, namedSecrets);
  if (!isAstLanguage(language)) return { findings: dedupe(secretFindings), parseError: null };

  const result = analyzeScript(content, parserOptions(path, language, true), secretLines, namedSecrets);
  return { findings: dedupe([...secretFindings, ...result.findings]), parseError: result.parseError };
}

/** JS 코드 한 덩어리를 AST 로 분석한다 (실패하면 사유만 돌려줌). */
function analyzeScript(
  code: string,
  options: ParserOptions,
  secretLines: Set<number>,
  namedSecrets: boolean,
): AnalysisResult {
  let ast: t.File;
  try {
    ast = parse(code, options) as unknown as t.File;
  } catch (error) {
    return { findings: [], parseError: `구문 분석 실패: ${(error as Error).message}` };
  }
  try {
    const analyzer = new FileAnalyzer(collectImports(ast), secretLines, namedSecrets);
    traverse(ast, {
      CallExpression: (p) => analyzer.call(p as AnyPath),
      OptionalCallExpression: (p) => analyzer.call(p as AnyPath),
      NewExpression: (p) => analyzer.newExpression(p as AnyPath),
      AssignmentExpression: (p) => analyzer.assignment(p as AnyPath),
      JSXAttribute: (p) => analyzer.jsxAttribute(p as AnyPath),
      ObjectProperty: (p) => analyzer.objectProperty(p as AnyPath),
      VariableDeclarator: (p) => analyzer.variableDeclarator(p as AnyPath),
      ClassProperty: (p) => analyzer.classProperty(p as AnyPath),
      BinaryExpression: (p) => analyzer.binaryExpression(p as AnyPath),
    });
    return { findings: analyzer.findings, parseError: null };
  } catch (error) {
    return { findings: [], parseError: `AST 분석 실패: ${(error as Error).message}` };
  }
}

// ── HTML: <script> 블록·이벤트 속성·javascript: URL 분석 ──────────

const SCRIPT_BLOCK = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
const JS_SCRIPT_TYPES = new Set([
  'text/javascript',
  'application/javascript',
  'text/ecmascript',
  'application/ecmascript',
  'module',
]);

/** 분석할 인라인 <script> 블록의 [시작, 끝) 위치. 외부 파일(src)·JSON·템플릿 등 JS 가 아닌 type 은 제외 */
export function extractScriptBlocks(html: string): Array<{ start: number; end: number }> {
  const blocks: Array<{ start: number; end: number }> = [];
  for (const match of html.matchAll(SCRIPT_BLOCK)) {
    const attrs = match[1] ?? '';
    const body = match[2] ?? '';
    if (/\bsrc\s*=/i.test(attrs) || !body.trim()) continue;
    const type = /\btype\s*=\s*["']?([^"'\s>]+)/i.exec(attrs)?.[1]?.toLowerCase();
    if (type && !JS_SCRIPT_TYPES.has(type)) continue;
    const start = (match.index ?? 0) + match[0].indexOf('>') + 1;
    blocks.push({ start, end: start + body.length });
  }
  return blocks;
}

/** 줄바꿈만 남기고 공백으로 지운다 (위치 유지). */
const blankText = (text: string) => text.replace(/[^\r\n]/g, ' ');

/** 블록 밖의 글자를 공백으로 바꿔 줄·열 위치가 원본 HTML 과 같은 JS 코드를 만든다. */
function blankOutside(html: string, start: number, end: number): string {
  return blankText(html.slice(0, start)) + html.slice(start, end) + blankText(html.slice(end));
}

/** 주석과 <script>·<style> 본문을 지워 마크업의 태그 속성만 찾게 한다 (JS 문자열 속 '<a onclick=…>' 제외). */
function maskNonMarkup(html: string): string {
  return html.replace(/<!--[\s\S]*?-->|(<(script|style)\b[^>]*>)[\s\S]*?(?=<\/\2\s*>)/gi, (match, openTag?: string) =>
    openTag ? openTag + blankText(match.slice(openTag.length)) : blankText(match),
  );
}

const URL_ATTRIBUTES = new Set(['href', 'src', 'action', 'formaction', 'xlink:href']);
const EVENT_ATTRIBUTE = /^on[a-z]+$/;

export interface CodeAttribute {
  name: string; // 소문자 속성 이름
  kind: 'handler' | 'url';
  start: number; // 원본 HTML 에서 값의 [시작, 끝) 위치 (따옴표 제외)
  end: number;
}

/** 이벤트 속성(onclick 등)과 URL 속성(href 등)의 값 위치. 값 안의 '>' 도 따옴표 단위로 건너뛴다. */
export function extractCodeAttributes(html: string): CodeAttribute[] {
  const masked = maskNonMarkup(html);
  const tagOpen = /<[a-zA-Z][^\s/>]*/g;
  const attribute = /[\s/]*([^\s"'>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/y;
  const found: CodeAttribute[] = [];
  for (let tag = tagOpen.exec(masked); tag; tag = tagOpen.exec(masked)) {
    let pos = tag.index + tag[0].length;
    attribute.lastIndex = pos;
    for (let m = attribute.exec(masked); m; m = attribute.exec(masked)) {
      pos = attribute.lastIndex;
      const name = (m[1] ?? '').toLowerCase();
      const value = m[2] ?? m[3] ?? m[4];
      const kind = EVENT_ATTRIBUTE.test(name) ? 'handler' : URL_ATTRIBUTES.has(name) ? 'url' : null;
      if (value === undefined || !kind) continue;
      const end = m[4] === undefined ? pos - 1 : pos; // 따옴표로 감싼 값은 닫는 따옴표 앞까지
      found.push({ name, kind, start: end - value.length, end });
    }
    tagOpen.lastIndex = pos; // 속성 값 안의 '<b>' 같은 글자를 태그로 보지 않는다.
  }
  return found;
}

const CHARACTER_REFERENCE = /&(?:#(\d{1,7})|#[xX]([0-9a-fA-F]{1,6})|([A-Za-z]+));/g;
const NAMED_REFERENCES: Record<string, string> = {
  quot: '"',
  apos: "'",
  amp: '&',
  lt: '<',
  gt: '>',
  nbsp: '\u00a0',
  Tab: '\t',
  NewLine: '\n',
  colon: ':',
  semi: ';',
  comma: ',',
  period: '.',
  lpar: '(',
  rpar: ')',
  lsqb: '[',
  rsqb: ']',
  lcub: '{',
  rcub: '}',
  sol: '/',
  bsol: '\\',
  equals: '=',
  plus: '+',
  excl: '!',
  grave: '`',
  dollar: '$',
  num: '#',
  percnt: '%',
  verbar: '|',
};

function decodeReference(match: RegExpMatchArray): string | null {
  const [, decimal, hex, named] = match;
  if (named !== undefined) return NAMED_REFERENCES[named] ?? null;
  const code = decimal !== undefined ? Number.parseInt(decimal, 10) : Number.parseInt(hex ?? '', 16);
  return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : null;
}

/** 속성 값의 문자 참조(&quot; 등)를 풀고, 풀린 글자마다 원본 HTML 위치를 기록한다 (마지막 칸은 끝 위치). */
function decodeAttribute(raw: string, base: number): { text: string; offsets: number[] } {
  const parts: string[] = [];
  const offsets: number[] = [];
  let last = 0;
  const copy = (from: number, to: number) => {
    parts.push(raw.slice(from, to));
    for (let i = from; i < to; i++) offsets.push(base + i);
  };
  for (const match of raw.matchAll(CHARACTER_REFERENCE)) {
    const decoded = decodeReference(match);
    if (decoded === null) continue;
    const index = match.index ?? 0;
    copy(last, index);
    parts.push(decoded);
    for (let k = 0; k < decoded.length; k++) offsets.push(base + index);
    last = index + match[0].length;
  }
  copy(last, raw.length);
  offsets.push(base + raw.length);
  return { text: parts.join(''), offsets };
}

/** Babel 과 같은 기준(\r\n·\n·\r·U+2028·U+2029)의 줄 시작 위치 */
function lineStarts(text: string): number[] {
  const starts = [0];
  for (const m of text.matchAll(/\r\n?|[\n\p{Zl}\p{Zp}]/gu)) starts.push((m.index ?? 0) + m[0].length);
  return starts;
}

function positionAt(starts: number[], offset: number): { line: number; col: number } {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((starts[mid] ?? 0) <= offset) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, col: offset - (starts[lo] ?? 0) + 1 };
}

export interface HtmlCodeSegment {
  /** 분석할 JavaScript 코드 */
  code: string;
  /** 속성이면 'onclick 속성'·'href 의 javascript: URL', <script> 블록이면 null */
  label: string | null;
  /** 속성 값이 시작하는 원본 HTML 줄 */
  line: number;
  /** 코드 기준 위치를 원본 HTML 기준 위치로 옮긴다. */
  place: (finding: Finding) => Finding;
}

/**
 * HTML 에서 JavaScript 로 분석할 조각: 인라인 <script> 블록, 이벤트 속성 값, javascript: URL 의 코드.
 * <script> 블록은 블록 밖을 공백으로 지워 위치가 그대로이고, 속성은 문자 참조를 푼 뒤 위치를 다시 계산한다.
 */
export function htmlCodeSegments(html: string): HtmlCodeSegment[] {
  const htmlLines = lineStarts(html);
  const segments: HtmlCodeSegment[] = extractScriptBlocks(html).map((block) => ({
    code: blankOutside(html, block.start, block.end),
    label: null,
    line: positionAt(htmlLines, block.start).line,
    place: (finding) => finding,
  }));
  for (const attr of extractCodeAttributes(html)) {
    const { text, offsets } = decodeAttribute(html.slice(attr.start, attr.end), attr.start);
    let codeStart = 0;
    let label = `${attr.name} 속성`;
    if (attr.kind === 'url') {
      const scheme = /^\s*javascript:/i.exec(text);
      if (!scheme) continue;
      codeStart = scheme[0].length;
      label = `${attr.name} 의 javascript: URL`;
    }
    const code = text.slice(codeStart);
    if (!code.trim()) continue;
    const codeLines = lineStarts(code);
    const toHtml = (line: number, col: number | null) => {
      const local = Math.min((codeLines[line - 1] ?? 0) + (col ?? 1) - 1, code.length);
      return positionAt(htmlLines, offsets[codeStart + local] ?? attr.end);
    };
    segments.push({
      code,
      label,
      line: positionAt(htmlLines, attr.start).line,
      place: (finding) => {
        const start = toHtml(finding.startLine, finding.startCol);
        const end = toHtml(finding.endLine, finding.endCol);
        return {
          ...finding,
          startLine: start.line,
          startCol: start.col,
          endLine: end.line,
          endCol: end.col,
          message: `${label}: ${finding.message}`,
        };
      },
    });
  }
  return segments;
}

/**
 * HTML 은 코드 조각마다 따로 분석한다(한 조각의 구문 오류가 다른 조각 분석을 막지 않게).
 * 탐지 위치(줄·열)는 원본 HTML 기준이다.
 */
function analyzeHtml(
  path: string,
  html: string,
  secretFindings: Finding[],
  secretLines: Set<number>,
  namedSecrets: boolean,
): AnalysisResult {
  const findings = [...secretFindings];
  const errors: string[] = [];
  const options = parserOptions(path, 'html', true);
  for (const segment of htmlCodeSegments(html)) {
    if (segment.label === null) {
      const result = analyzeScript(segment.code, options, secretLines, namedSecrets);
      findings.push(...result.findings);
      if (result.parseError) errors.push(result.parseError);
      continue;
    }
    // 속성 코드의 줄 번호는 원본과 달라 시크릿 중복 확인은 위치를 옮긴 뒤에 한다.
    const result = analyzeScript(segment.code, options, new Set(), namedSecrets);
    for (const finding of result.findings.map(segment.place)) {
      if (finding.ruleCode === 'VS-SECRET' && secretLines.has(finding.startLine)) continue;
      findings.push(finding);
    }
    if (result.parseError) errors.push(`${segment.line}행 ${segment.label} — ${result.parseError}`);
  }
  return { findings: dedupe(findings), parseError: errors.length ? errors.join(' / ').slice(0, 500) : null };
}
