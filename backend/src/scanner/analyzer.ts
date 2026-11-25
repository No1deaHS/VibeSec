/**
 * 파일 단위 보안 분석기.
 * JS/TS·HTML(<script>·이벤트 속성·javascript: URL)은 Babel AST + 오염 추적으로 규칙을 검사하고, 시크릿은 모든 파일에서 패턴 매칭으로 병행 탐지한다.
 * .env·SQL 마이그레이션·Firebase 규칙 같은 설정 파일은 baas.ts 에서 본다.
 */
import { type ParserOptions, parse } from '@babel/parser';
import traverse from '@babel/traverse';
import type * as t from '@babel/types';
import { clientSecretMessage, configFileFindings, exposedSecretEnv, type ProjectContext } from './baas.js';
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
  allowlistCallPolarity,
  type ConditionalGuard,
  dynamicPaths,
  FIXED_ORIGIN,
  type FrameworkSources,
  flip,
  isGuardedConditional,
  isNumericSafe,
  isOwnOriginUrl,
  isSanitizerCall,
  isStaticValue,
  leadingStatic,
  memberChain,
  type Polarity,
  propertyName,
  requestChain,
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
  | 'safe-eval'
  | 'mathjs'
  | 'libxmljs'
  | 'express-session'
  | 'cookie-parser'
  | 'v8'
  | 'http'
  | 'axios'
  | 'got'
  | 'node-fetch'
  | 'request'
  | 'superagent'
  | 'needle'
  | 'next/navigation';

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
  // "안전한 eval" 라이브러리: 샌드박스 탈출이 반복 보고되어 사용자 입력 실행은 eval 과 같게 본다.
  notevil: 'safe-eval',
  'safe-eval': 'safe-eval',
  'static-eval': 'safe-eval',
  mathjs: 'mathjs',
  libxmljs: 'libxmljs',
  libxmljs2: 'libxmljs',
  'express-session': 'express-session',
  'cookie-session': 'express-session',
  'cookie-parser': 'cookie-parser',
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
  'next/navigation': 'next/navigation',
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
/** MongoDB 드라이버·Mongoose 의 조건(filter)을 첫 인자로 받는 메서드 */
const MONGO_METHODS = new Set([
  'find',
  'findOne',
  'findOneAndUpdate',
  'findOneAndDelete',
  'findOneAndReplace',
  'update',
  'updateOne',
  'updateMany',
  'deleteOne',
  'deleteMany',
  'remove',
  'replaceOne',
  'countDocuments',
  'count',
  'exists',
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

/**
 * 숫자·고정 상수로만 만든 값인지: Math.floor(Math.random() * 10).toString(), OPERATORS[i] (리터럴만 담은 const 배열)
 * 처럼 외부 입력이 끼어들 수 없는 값.
 */
function isConstantValue(path: AnyPath | null | undefined, depth = 0): boolean {
  if (!path?.node || depth > 4) return false;
  if (isStaticValue(path) || isNumericSafe(path)) return true;
  const node = path.node as t.Node;
  if (node.type === 'CallExpression' && node.callee.type === 'MemberExpression') {
    const method = propertyName(node.callee);
    const object = (path.get('callee') as AnyPath).get('object') as AnyPath;
    return (method === 'toString' || method === 'toFixed') && isNumericSafe(object);
  }
  if (node.type === 'MemberExpression' && node.computed && node.object.type === 'Identifier') {
    const binding = path.scope.getBinding(node.object.name);
    const init = binding?.constant && binding.path.isVariableDeclarator() ? binding.path.node.init : null;
    return (
      init?.type === 'ArrayExpression' &&
      init.elements.every((e) => e?.type === 'StringLiteral' || e?.type === 'NumericLiteral')
    );
  }
  if (node.type === 'Identifier') {
    const binding = path.scope.getBinding(node.name);
    if (!binding?.constant || !binding.path.isVariableDeclarator()) return false;
    return isConstantValue(binding.path.get('init') as AnyPath, depth + 1);
  }
  return false;
}

/** 문자열 결합의 모든 동적 부분이 숫자·고정 상수인 식 (eval('3*4+1') 처럼 입력이 없는 계산식) */
function isConstantExpression(path: AnyPath): boolean {
  if (isConstantValue(path)) return true;
  const segments = stringSegments(path);
  return !!segments && dynamicPaths(segments).every((p) => isConstantValue(p));
}

/** vm 샌드박스로 넘긴 객체: { … } · vm.createContext({ … }) · 그런 객체를 담은 변수 */
function contextObject(path: AnyPath | undefined, depth = 0): AnyPath | null {
  if (!path?.node || depth > 3) return null;
  if (path.isObjectExpression()) return path;
  if (path.isCallExpression()) return contextObject((path.get('arguments') as AnyPath[])[0], depth + 1);
  if (path.isIdentifier()) {
    const decl = path.scope.getBinding(path.node.name)?.path as AnyPath | undefined;
    if (decl?.isVariableDeclarator()) return contextObject(decl.get('init') as AnyPath, depth + 1);
  }
  return null;
}

// ── 경로 검증 인식 (VS-PATH) ─────────────────────────────

const TRAVERSAL_MARKERS = new Set(['..', '../', '..\\', '/', '\\']);
const PATH_NORMALIZERS = new Set(['resolve', 'normalize', 'join', 'realpath', 'realpathSync']);

/** a && b → [a, b] */
const splitLogical = (node: t.Node, operator: '&&' | '||'): t.Node[] =>
  node.type === 'LogicalExpression' && node.operator === operator
    ? [...splitLogical(node.left, operator), ...splitLogical(node.right, operator)]
    : [node];

function exits(node: t.Statement): boolean {
  if (node.type === 'ReturnStatement' || node.type === 'ThrowStatement') return true;
  if (node.type !== 'BlockStatement') return false;
  const last = node.body[node.body.length - 1];
  return !!last && exits(last);
}

/**
 * 경로 식이 참조하는 변수 이름과 멤버 식(변수 초기값이 참조하는 것까지 한 단계).
 * req.query.file 처럼 변수에 담지 않고 바로 쓴 값도 같은 멤버 식을 검사한 조건이면 검증으로 본다.
 */
function referencedKeys(target: AnyPath): Set<string> {
  const names = new Set<string>();
  const addChain = (node: t.Node) => {
    const chain = memberChain(node);
    if (chain && chain.length > 1) names.add(chain.join('.'));
  };
  const collect = (p: AnyPath) => {
    if (p.isIdentifier()) names.add(p.node.name);
    addChain(p.node);
    p.traverse({
      Identifier(inner: AnyPath) {
        if (inner.isReferencedIdentifier()) names.add(inner.node.name);
      },
      MemberExpression(inner: AnyPath) {
        addChain(inner.node);
      },
      OptionalMemberExpression(inner: AnyPath) {
        addChain(inner.node);
      },
    });
  };
  collect(target);
  for (const name of [...names]) {
    const decl = target.scope.getBinding(name)?.path as AnyPath | undefined;
    const init = decl?.isVariableDeclarator() ? (decl.get('init') as AnyPath) : null;
    if (init?.node) collect(init);
  }
  return names;
}

/** path.resolve·normalize 로 정규화한 경로 변수인지 (원본 입력의 startsWith 검사는 ../ 로 우회된다) */
function isNormalizedPath(node: t.Node, scope: AnyPath['scope']): boolean {
  if (node.type !== 'Identifier') return false;
  const decl = scope.getBinding(node.name)?.path as AnyPath | undefined;
  const init = decl?.isVariableDeclarator() ? (decl.node as t.VariableDeclarator).init : null;
  if (init?.type !== 'CallExpression') return false;
  const chain = memberChain(init.callee) ?? (init.callee.type === 'Identifier' ? [init.callee.name] : null);
  return PATH_NORMALIZERS.has(chain?.[chain.length - 1] ?? '');
}

/**
 * 경로 검증 조건의 방향. 참일 때 안전: 정규화 경로의 startsWith(기준 폴더), 고정 목록 includes/has, isAllowedFile(x).
 * 거짓일 때 안전: x.includes('..' | '/'), /\.\./.test(x), isDisallowedPath(x). 목록·이름 기준은 allowlistCallPolarity.
 */
function pathGuardPolarity(
  node: t.Node,
  names: Set<string>,
  scope: AnyPath['scope'],
  isTrustedList: (n: t.Node) => boolean,
  isStable: (n: t.Node, key: string) => boolean,
): Polarity | null {
  if (node.type === 'UnaryExpression' && node.operator === '!')
    return flip(pathGuardPolarity(node.argument, names, scope, isTrustedList, isStable));
  if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return null;
  // file 또는 req.query.file 처럼 경로 식이 쓰는 것과 같은 변수·멤버 식을 검사하고, 그 뒤에 다시 대입하지 않았는지
  const isSubject = (n: t.Node | null | undefined) => {
    const key = n?.type === 'Identifier' ? n.name : (memberChain(n)?.join('.') ?? '');
    return !!n && names.has(key) && isStable(n, key);
  };
  const args = node.arguments as t.Node[];
  const callee = node.callee;
  if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') {
    const method = propertyName(callee);
    const object = callee.object;
    if (method === 'startsWith' && isSubject(object) && isNormalizedPath(object, scope)) return 'safe-if-true';
    if (method === 'includes' && isSubject(object) && TRAVERSAL_MARKERS.has(literalValue(args[0]) ?? '')) {
      return 'safe-if-false';
    }
    if (
      method === 'test' &&
      object.type === 'RegExpLiteral' &&
      object.pattern.includes('\\.\\.') &&
      args.some(isSubject)
    ) {
      return 'safe-if-false';
    }
  }
  return allowlistCallPolarity(node, {
    isSubject,
    isTrustedList,
    trustsNamedCheck: (callee) => isLocalFunction(scope, callee),
  });
}

/** 파일 경로 사용 지점이 if 문의 경로 검증으로 보호되는지 */
function isPathGuarded(sink: AnyPath, target: AnyPath, isTrustedList: (n: t.Node) => boolean): boolean {
  const names = referencedKeys(target);
  const isStable = (n: t.Node, key: string) => !reassignedBetween(sink, key, n.end ?? 0);
  return isGuarded(sink, (n) => pathGuardPolarity(n, names, sink.scope, isTrustedList, isStable));
}

/** 함수(또는 파일)마다 모은 대입: 대입한 변수·멤버 식 이름과 위치 */
const ASSIGNMENTS = new WeakMap<t.Node, Array<{ target: string; start: number }>>();

/**
 * 검사 조건(from) 뒤, 사용 지점(sink) 전에 같은 변수·멤버 식이나 그 상위 객체에 다시 대입했는지.
 * if (!FILES.includes(req.query.file)) return; req.query.file = other; 처럼 검사한 값을 바꾸면 검증이 아니다.
 */
function reassignedBetween(sink: AnyPath, key: string, from: number): boolean {
  const scope = (sink.getFunctionParent() ?? sink.findParent((p: AnyPath) => p.isProgram())) as AnyPath | null;
  if (!scope) return false;
  let assignments = ASSIGNMENTS.get(scope.node);
  if (!assignments) {
    const found: Array<{ target: string; start: number }> = [];
    scope.traverse({
      AssignmentExpression(inner: AnyPath) {
        const left = (inner.node as t.AssignmentExpression).left;
        const target = left.type === 'Identifier' ? left.name : memberChain(left)?.join('.');
        if (target) found.push({ target, start: inner.node.start ?? 0 });
      },
    });
    assignments = found;
    ASSIGNMENTS.set(scope.node, found);
  }
  const to = (sink.node as t.Node).start ?? 0;
  return assignments.some(
    ({ target, start }) => start > from && start < to && (key === target || key.startsWith(`${target}.`)),
  );
}

/** typeof x === 'string' 처럼 값이 원시 타입임을 확인하는 조건의 방향 (NoSQL 연산자 객체 차단) */
function typeGuardPolarity(node: t.Node, keys: Set<string>): Polarity | null {
  if (node.type === 'UnaryExpression' && node.operator === '!') return flip(typeGuardPolarity(node.argument, keys));
  const keyOf = (n: t.Node) => (n.type === 'Identifier' ? n.name : (memberChain(n)?.join('.') ?? ''));
  if (node.type === 'BinaryExpression' && ['===', '==', '!==', '!='].includes(node.operator)) {
    const [typeOf, literal] = node.left.type === 'UnaryExpression' ? [node.left, node.right] : [node.right, node.left];
    if (typeOf.type !== 'UnaryExpression' || typeOf.operator !== 'typeof' || !keys.has(keyOf(typeOf.argument)))
      return null;
    if (!['string', 'number', 'boolean'].includes(literalValue(literal) ?? '')) return null;
    return node.operator.startsWith('!') ? 'safe-if-false' : 'safe-if-true';
  }
  // ObjectId.isValid(x), mongoose.isValidObjectId(x), validator.isMongoId(x)
  if (node.type === 'CallExpression') {
    const name = node.callee.type === 'Identifier' ? node.callee.name : propertyName(node.callee);
    if (name && /^is[A-Z]/.test(name) && node.arguments.some((a) => keys.has(keyOf(a)))) return 'safe-if-true';
  }
  return null;
}

// ── URL 검증 인식 (VS-SSRF) ───────────────────────────────

const URL_PARTS = new Set(['hostname', 'host', 'origin', 'href']);

/** 식이 가리키는 URL 값의 키 후보: body.url → ['body.url'], target.hostname → [..., 'target'], new URL(x).host → [..., x] */
function urlKeys(node: t.Node | null | undefined): string[] {
  const keys: string[] = [];
  let current = unwrapNode(node);
  for (let i = 0; i < 3 && current; i++) {
    const chain = memberChain(current);
    if (chain) keys.push(chain.join('.'));
    if (
      (current.type === 'MemberExpression' || current.type === 'OptionalMemberExpression') &&
      URL_PARTS.has(propertyName(current) ?? '')
    ) {
      current = current.object;
    } else if (
      current.type === 'NewExpression' &&
      current.callee.type === 'Identifier' &&
      current.callee.name === 'URL'
    ) {
      // new URL(경로, 기준): 상대 경로면 목적지 호스트는 기준이 정하므로 기준도 검사 대상이다
      if (current.arguments[1]) keys.push(...urlKeys(current.arguments[1]));
      current = current.arguments[0] ?? null;
    } else break;
  }
  return keys;
}

/** 요청을 보내는 URL 식의 키: 식 자체, 문자열에 끼운 값, 변수의 초기값(const target = new URL(body.url) → body.url) */
function targetUrlKeys(url: AnyPath): Set<string> {
  const keys = new Set(urlKeys(url.node));
  const segments = stringSegments(url);
  for (const dynamic of segments ? dynamicPaths(segments) : []) for (const key of urlKeys(dynamic.node)) keys.add(key);
  const node = unwrapNode(url.node);
  if (node?.type === 'Identifier') {
    const decl = url.scope.getBinding(node.name)?.path as AnyPath | undefined;
    if (decl?.isVariableDeclarator())
      for (const key of urlKeys((decl.node as t.VariableDeclarator).init)) keys.add(key);
  }
  return keys;
}

/**
 * URL 검증 조건의 방향. 참일 때 안전: u.hostname === '고정 호스트', u.startsWith('https://고정 출처/'),
 * 고정 목록.has/includes(u.hostname)·isAllowedHost(u.hostname). 거짓일 때 안전: isDisallowedHost(u.hostname).
 * 같은 URL 값을 검사할 때만 인정한다. 목록·이름 기준은 allowlistCallPolarity 를 경로 검증과 함께 쓴다.
 * 검증으로 보지 않는 것: u.includes('slack.com') 같은 부분 문자열 검사, isString·isValidUrl 처럼 형식만 보는 함수,
 * body.allowlist.includes(u) 처럼 목록이 사용자 입력이거나 이 함수 안에서 바뀌는 경우 (isTrustedList 가 판단).
 */
function urlGuardPolarity(
  node: t.Node,
  keys: Set<string>,
  isTrustedList: (n: t.Node) => boolean,
  isStable: (n: t.Node, key: string) => boolean,
  trustsNamedCheck: (callee: t.Node) => boolean,
): Polarity | null {
  if (node.type === 'UnaryExpression' && node.operator === '!') {
    return flip(urlGuardPolarity(node.argument, keys, isTrustedList, isStable, trustsNamedCheck));
  }
  const isSubject = (n: t.Node | null | undefined) =>
    !!n && urlKeys(n).some((key) => keys.has(key) && isStable(n, key));
  if (node.type === 'BinaryExpression' && ['===', '==', '!==', '!='].includes(node.operator)) {
    const sides = [node.left, node.right];
    if (!sides.some((n) => !!literalValue(n)) || !sides.some(isSubject)) return null;
    return node.operator.startsWith('!') ? 'safe-if-false' : 'safe-if-true';
  }
  if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return null;
  const callee = node.callee;
  const args = node.arguments as t.Node[];
  const member = callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression' ? callee : null;
  const fixedOrigin = FIXED_ORIGIN.test(literalValue(args[0]) ?? '');
  if (propertyName(callee) === 'startsWith' && member && isSubject(member.object) && fixedOrigin) return 'safe-if-true';
  return allowlistCallPolarity(node, { isSubject, isTrustedList, trustsNamedCheck });
}

/** 서버 요청 지점이 같은 URL 에 대한 if 문 검증(허용 목록 등)으로 보호되는지 */
function isUrlGuarded(sink: AnyPath, url: AnyPath, isTrustedList: (n: t.Node) => boolean): boolean {
  const keys = targetUrlKeys(url);
  const isStable = (n: t.Node, key: string) => !reassignedBetween(sink, key, n.end ?? 0);
  const trustsNamedCheck = (callee: t.Node) => isLocalFunction(sink.scope, callee);
  return keys.size > 0 && isGuarded(sink, (n) => urlGuardPolarity(n, keys, isTrustedList, isStable, trustsNamedCheck));
}

/**
 * 같은 파일에 정의한 함수인지 (function isAllowed() {}·const isAllowed = () => …).
 * 다른 모듈에서 가져온 검사 함수(security.isRedirectAllowed)는 구현을 볼 수 없어 이름만으로 믿지 않는다.
 * 경로·URL·리다이렉트 검증 모두 이 기준으로 이름 기반 검사 함수를 믿는다.
 */
function isLocalFunction(scope: AnyPath['scope'], callee: t.Node): boolean {
  if (callee.type !== 'Identifier') return false;
  const binding = scope.getBinding(callee.name);
  if (binding?.kind === 'hoisted') return true;
  const init = binding?.kind === 'const' && binding.path.isVariableDeclarator() ? binding.path.node.init : null;
  return init?.type === 'ArrowFunctionExpression' || init?.type === 'FunctionExpression';
}

// ── 고정 목록 판단 (경로·URL·리다이렉트 검증 공통) ──────────────

/** 목록을 바꾸는 메서드: 고정 목록이라도 검사하는 함수 안에서 값을 더하면 허용 목록으로 보지 않는다 */
const LIST_MUTATORS = new Set(['push', 'unshift', 'splice', 'add', 'set', 'fill', 'copyWithin']);

type Binding = NonNullable<ReturnType<AnyPath['scope']['getBinding']>>;

/** fn 함수 안(안쪽 콜백 포함)에서 목록을 바꾸는지: LIST.push(x)·LIST.add(x)·LIST.set(k, v)·LIST[i] = x */
function mutatedWithin(binding: Binding, fn: t.Node | null): boolean {
  return (binding.referencePaths as AnyPath[]).some((ref) => {
    if (fn && !ref.findParent((p: AnyPath) => p.node === fn)) return false;
    const member = ref.parentPath as AnyPath | null;
    if (!member || !(member.isMemberExpression() || member.isOptionalMemberExpression())) return false;
    if ((member.node as t.MemberExpression).object !== ref.node) return false;
    const user = member.parentPath as AnyPath | null;
    if (user?.isCallExpression() || user?.isOptionalCallExpression()) {
      const called = (user.node as t.CallExpression).callee === member.node;
      return called && LIST_MUTATORS.has(propertyName(member.node) ?? '');
    }
    return !!user?.isAssignmentExpression() && (user.node as t.AssignmentExpression).left === member.node;
  });
}

/** ['a', 'b'] 나 new Set(['a', 'b']) 처럼 원소가 모두 리터럴인 목록 */
function isLiteralList(node: t.Node | null | undefined): boolean {
  if (node?.type === 'NewExpression') {
    if (node.callee.type !== 'Identifier' || (node.callee.name !== 'Set' && node.callee.name !== 'Map')) return false;
    return node.arguments.length === 0 || isLiteralList(node.arguments[0]);
  }
  if (node?.type !== 'ArrayExpression') return false;
  return node.elements.every(
    (e) => !!e && (e.type === 'NumericLiteral' || literalValue(e) !== null || isLiteralList(e)),
  );
}

/**
 * new URL(경로, req.url) 의 경로 인자. 기준이 요청 자신의 주소(req.url·request.nextUrl)나 고정값이면
 * 목적지의 출처는 첫 인자가 정하므로 그 값만 검사하면 된다. 변수는 초기값까지 따라간다.
 */
function sameOriginUrlInput(path: AnyPath, depth = 0): AnyPath | null {
  let current = path;
  while (current.isTSAsExpression() || current.isTSNonNullExpression() || current.isParenthesizedExpression()) {
    current = current.get('expression') as AnyPath;
  }
  if (current.isIdentifier()) {
    const decl = current.scope.getBinding(current.node.name)?.path as AnyPath | undefined;
    const init = decl?.isVariableDeclarator() ? (decl.get('init') as AnyPath) : null;
    return init?.node && depth < 2 ? sameOriginUrlInput(init, depth + 1) : null;
  }
  const node = current.node as t.Node;
  if (node.type !== 'NewExpression' || node.callee.type !== 'Identifier' || node.callee.name !== 'URL') return null;
  const [input, base] = current.get('arguments') as AnyPath[];
  if (!input?.node || !base?.node) return null;
  return isOwnOriginUrl(base.node) || isStaticValue(base) ? input : null;
}

/**
 * 사용 지점이 같은 함수 안의 if 문 검증으로 보호되는지.
 * - if (검증) { 사용 } / if (위험) { … } else { 사용 }
 * - if (위험) return; … 사용
 */
function isGuarded(sink: AnyPath, polarity: (n: t.Node) => Polarity | null): boolean {
  let current: AnyPath = sink;
  while (current.parentPath && !current.isFunction()) {
    const parent = current.parentPath as AnyPath;
    if (parent.isIfStatement()) {
      const test = (parent.node as t.IfStatement).test;
      if (current.key === 'consequent' && splitLogical(test, '&&').some((c) => polarity(c) === 'safe-if-true')) {
        return true;
      }
      if (current.key === 'alternate' && splitLogical(test, '||').some((c) => polarity(c) === 'safe-if-false')) {
        return true;
      }
    }
    if (parent.isBlockStatement() || parent.isProgram()) {
      const body = (parent.node as t.BlockStatement).body;
      const before = body.slice(0, Math.max(body.indexOf(current.node as t.Statement), 0));
      const earlyExit = before.some(
        (stmt) =>
          stmt.type === 'IfStatement' &&
          exits(stmt.consequent) &&
          splitLogical(stmt.test, '||').some((c) => polarity(c) === 'safe-if-false'),
      );
      if (earlyExit) return true;
    }
    current = parent;
  }
  return false;
}

// ── 분석기 ────────────────────────────────────────────────

class FileAnalyzer {
  readonly findings: Finding[] = [];
  private readonly tracker: TaintTracker;
  private readonly secretLines: Set<number>;

  constructor(
    private readonly imports: Imports,
    secretLines: Set<number>,
    /** false 면 이름 기반 시크릿(password = '…')을 보지 않는다 (테스트·번역 파일) */
    private readonly namedSecrets: boolean,
    /** API 라우트·서버 폴더처럼 브라우저 번들에 들어가지 않는 파일 */
    private readonly serverOnly = false,
    /** Next.js page 의 searchParams·서버 액션 인자처럼 파일마다 정해지는 입력 출처 */
    sources?: FrameworkSources,
  ) {
    this.secretLines = secretLines;
    this.tracker = new TaintTracker(sources);
  }

  // VS-CLIENT-SECRET: process.env.NEXT_PUBLIC_…·import.meta.env.VITE_… 로 서버 전용 키를 읽는다.
  memberExpression(path: AnyPath): void {
    const name = envVariableName(path.node);
    if (name && exposedSecretEnv(name)) this.reportClientSecret(name, path.node);
  }

  // VS-CLIENT-SECRET: SvelteKit 의 import { PUBLIC_… } from '$env/static/public'
  importDeclaration(path: AnyPath): void {
    const node = path.node as t.ImportDeclaration;
    if (!/^\$env\/(?:static|dynamic)\/public$/.test(node.source.value)) return;
    for (const spec of node.specifiers) {
      if (spec.type !== 'ImportSpecifier') continue;
      const name = spec.imported.type === 'Identifier' ? spec.imported.name : spec.imported.value;
      if (exposedSecretEnv(name)) this.reportClientSecret(name, spec);
    }
  }

  private reportClientSecret(name: string, node: t.Node): void {
    // 서버 파일의 참조는 그 자체로는 번들에 들어가지 않지만, 이름이 공개용이라 클라이언트 코드에서 쓰는 순간 노출된다.
    this.add(
      'VS-CLIENT-SECRET',
      node,
      this.serverOnly ? 'MEDIUM' : 'HIGH',
      this.serverOnly
        ? `${clientSecretMessage(name)} (지금은 서버 파일이지만, 클라이언트 코드에서 이 이름을 쓰는 순간 번들에 들어갑니다)`
        : clientSecretMessage(name),
    );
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
    this.checkNoSql(path, callee, args);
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
    this.checkHardcodedKey(callee, args);
    this.checkXxe(path, callee, args);
  }

  // VS-XXE: libxmljs 의 noent(엔티티 치환)·dtdload(외부 DTD 로드)는 외부 엔티티로 서버 파일을 읽게 한다.
  private checkXxe(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    if (callee.module !== 'libxmljs') return;
    if (!['parseXml', 'parseXmlString', 'parseXmlAsync', 'parseXmlStringAsync'].includes(callee.fn)) return;
    const options = unwrapNode(args[1]?.node);
    const enabled = ['noent', 'dtdload'].filter((key) => isTrue(objectProp(options, key)));
    if (enabled.length === 0) return;
    const tainted = this.tainted(args[0]);
    this.add(
      'VS-XXE',
      path.node,
      tainted ? 'HIGH' : 'MEDIUM',
      `XML 파서에 ${enabled.join('·')} 옵션을 켜 외부 엔티티로 서버 파일을 읽거나 내부망에 요청할 수 있습니다${tainted ? ' (사용자가 보낸 XML)' : ''}.`,
    );
  }

  /**
   * VS-SECRET (서명·암호 키 인자): session({ secret: 'keyboard cat' }) 처럼 키 자리에 고정 문자열을 넣은 경우.
   * 시크릿처럼 보이지 않는 예제 값이어도 누구나 아는 키라 세션·토큰을 위조할 수 있다.
   */
  private checkHardcodedKey(callee: Callee, args: AnyPath[]): void {
    if (!this.namedSecrets) return;
    const { module, fn } = callee;
    let key: AnyPath | null | undefined = null;
    let label = '';
    if (module === 'express-session' && fn === 'default') {
      key = objectPropPath(args[0], 'secret') ?? objectPropPath(args[0], 'keys');
      label = '세션 서명 키';
    } else if (module === 'cookie-parser' && fn === 'default') {
      key = args[0];
      label = '쿠키 서명 키';
    } else if (module === 'jsonwebtoken' && (fn === 'sign' || fn === 'verify')) {
      key = args[1];
      label = 'JWT 서명 키';
    } else if (module === 'crypto' && ['createHmac', 'createCipheriv', 'createDecipheriv'].includes(fn)) {
      key = args[1];
      label = fn === 'createHmac' ? 'HMAC 키' : '암호화 키';
    }
    if (!key?.node) return;
    const candidates = key.isArrayExpression() ? (key.get('elements') as AnyPath[]) : [key];
    for (const candidate of candidates) {
      const value = literalValue(candidate.node);
      const loc = candidate.node?.loc;
      if (!value || !loc || this.secretLines.has(loc.start.line)) continue;
      this.secretLines.add(loc.start.line);
      this.add('VS-SECRET', candidate.node, 'MEDIUM', `${label}를 코드에 고정했습니다: ${maskValue(value)}`);
    }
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

  // VS-NOSQL (연산자 주입): coll.findOne({ email: req.body.email }) 에 {"$ne": null} 이 들어오면 조건이 무력화된다.
  private checkNoSql(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    if (!MONGO_METHODS.has(callee.fn) || callee.module !== null) return;
    const calleeNode = unwrapNode((path.node as t.CallExpression).callee);
    if (calleeNode?.type !== 'MemberExpression' && calleeNode?.type !== 'OptionalMemberExpression') return;
    // 조건+변경 두 인자를 받는 MongoDB update 와 달리 user.update({ … }) 는 ORM 인스턴스의 값 변경이다.
    if (/update|replace/i.test(callee.fn) && args.length < 2) return;
    const filter = args[0];
    if (!filter?.isObjectExpression()) return;
    // Sequelize·Prisma·TypeORM 은 { where: … } 로 조건을 받고 "$ne" 같은 연산자 문자열을 해석하지 않는다.
    if (args.some((a) => a.isObjectExpression() && objectProp(a.node, 'where'))) return;
    for (const prop of filter.get('properties') as AnyPath[]) {
      if (!prop.isObjectProperty() || prop.node.computed) continue;
      const value = prop.get('value') as AnyPath;
      const chain = requestChain(value);
      // body(JSON)·query(qs) 는 객체가 들어올 수 있다. params·headers 는 항상 문자열이다.
      const part = chain && (chain[1] === 'request' || chain[1] === 'req' ? chain[2] : chain[1]);
      if (!chain || (part !== 'body' && part !== 'query')) continue;
      // if (typeof req.body.id !== 'string') return; 처럼 원시 타입을 확인했으면 안전
      const keys = new Set([
        chain.join('.'),
        value.isIdentifier() ? value.node.name : (memberChain(value.node)?.join('.') ?? ''),
      ]);
      if (!isGuarded(path, (n) => typeGuardPolarity(n, keys))) {
        this.add(
          'VS-NOSQL',
          path.node,
          'HIGH',
          `요청 값(${chain.join('.')})을 가공 없이 조건에 넣어 {"$ne": null} 같은 연산자 주입이 가능합니다.`,
        );
        return;
      }
    }
  }

  // VS-NOSQL ($where): MongoDB 서버에서 JavaScript 로 실행되는 조건
  private checkWhere(value: AnyPath, node: t.Node): void {
    if (!value.node || value.isFunction() || isStaticValue(value)) return;
    const segments = stringSegments(value);
    const dynamic = segments ? dynamicPaths(segments).filter((p) => !isStaticValue(p) && !isNumericSafe(p)) : [value];
    if (dynamic.length === 0) return;
    const tainted = dynamic.some((p) => this.tainted(p));
    this.add(
      'VS-NOSQL',
      node,
      tainted ? 'HIGH' : 'MEDIUM',
      `$where 에 ${tainted ? '사용자 입력' : '동적 값'}을 결합해 MongoDB 서버에서 JavaScript 로 실행됩니다. 일반 조건 연산자를 쓰세요.`,
    );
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

  /** 사용자 입력이 섞인 경로이고, 허용 목록 조건식이나 감싼 if 문의 경로 검증으로 보호되지 않았는지 */
  private unguardedPath(sink: AnyPath, target: AnyPath): boolean {
    if (!this.tainted(target) || isPathGuarded(sink, target, (n) => this.isTrustedList(sink, n))) return false;
    // `${id}.${ext}` 에서 입력 부분(ext)이 모두 `list.includes(v) ? v : 'jpg'` 처럼 검증된 값이면 안전
    if (isGuardedConditional(target, this.guards)) return false;
    const segments = stringSegments(target);
    const tainted = segments ? dynamicPaths(segments).filter((p) => this.tainted(p)) : [];
    return !(tainted.length > 0 && tainted.every((p) => isGuardedConditional(p, this.guards)));
  }

  // VS-PATH
  private checkPath(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    const target = args[0];
    if (!target?.node) return;
    if (callee.module === 'fs' && FS_PATH_FUNCTIONS.has(callee.fn)) {
      if (this.unguardedPath(path, target)) {
        this.add('VS-PATH', path.node, 'HIGH', `사용자 입력으로 만든 경로를 fs.${callee.fn}()에 사용합니다.`);
      }
      return;
    }
    if (callee.root && RESPONSE_OBJECTS.has(callee.root) && ['sendFile', 'download'].includes(callee.fn)) {
      const options = args.find((a, i) => i > 0 && a.isObjectExpression());
      if (objectProp(options?.node, 'root')) return;
      if (this.unguardedPath(path, target)) {
        this.add('VS-PATH', path.node, 'HIGH', `사용자 입력으로 만든 경로의 파일을 ${callee.fn}()로 응답합니다.`);
      }
    }
  }

  /**
   * 허용 목록으로 인정할 고정 목록인지: ['a', 'b']·new Set(['a']) 리터럴, 또는 const 로 선언했거나 가져온 목록 중
   * 초기값에 사용자 입력이 섞이지 않고, 검사하는 함수 안에서 push·add·set·splice 등으로 바뀌지 않는 것.
   * body.allowlist 같은 멤버 식, let·var·매개변수, includes 가 부분 문자열 검사가 되는 문자열 상수는 인정하지 않는다.
   */
  private isTrustedList(at: AnyPath, node: t.Node): boolean {
    const list = unwrapNode(node);
    if (list?.type === 'ArrayExpression' || list?.type === 'NewExpression') return isLiteralList(list);
    if (list?.type !== 'Identifier') return false;
    const binding = at.scope.getBinding(list.name);
    if (!binding || (binding.kind !== 'const' && binding.kind !== 'module')) return false;
    if (mutatedWithin(binding, at.getFunctionParent()?.node ?? null)) return false;
    if (binding.kind === 'module') return true; // import { ALLOWED_HOSTS } from '@/config'
    const init = (binding.path as AnyPath).get('init') as AnyPath | undefined;
    if (!init?.node || init.isStringLiteral() || init.isTemplateLiteral()) return false;
    return !this.containsTainted(init);
  }

  /** 식 안 어디에든 사용자 입력이 있는지 (new Set(body.hosts)·body.hosts.filter(Boolean) 처럼 추적이 끊기는 가공 안쪽까지) */
  private containsTainted(path: AnyPath): boolean {
    if (this.tainted(path)) return true;
    let found = false;
    path.traverse({
      enter: (inner: AnyPath) => {
        if (found || inner.isFunction()) return inner.skip();
        if (!inner.isExpression() || (inner.isIdentifier() && !inner.isReferencedIdentifier())) return;
        if (this.tainted(inner)) {
          found = true;
          inner.stop();
        }
      },
    });
    return found;
  }

  /** 조건식 검증(isGuardedConditional)에 넘기는 기준: 고정 목록·오염 여부는 이 파일의 오염 추적으로 판단한다 */
  private readonly guards: ConditionalGuard = {
    isTrustedList: (at, node) => this.isTrustedList(at, node),
    isTainted: (path) => this.tainted(path),
    shapeChecks: 'any',
    trustsNamedCheck: (at, callee) => isLocalFunction(at.scope, callee),
  };

  /** 리다이렉트 목적지 검증: x.startsWith('/') 같은 모양 검사는 /\evil.com 으로 우회되어 고정 출처 접두어만 인정 */
  private readonly redirectGuards: ConditionalGuard = { ...this.guards, shapeChecks: 'fixed-origin' };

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
    if (isUrlGuarded(path, url, (n) => this.isTrustedList(path, n))) return;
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
    if (key === '$where') {
      this.checkWhere(path.get('value') as AnyPath, node);
      return;
    }
    // OpenAI·Anthropic 등 SDK 는 키 노출을 막으려 브라우저 실행을 기본으로 막는다. 이 옵션은 그 보호를 끈다.
    if (key === 'dangerouslyAllowBrowser' && isTrue(node.value)) {
      if (this.namedSecrets) {
        this.add(
          'VS-CLIENT-SECRET',
          node,
          'HIGH',
          'AI SDK 의 dangerouslyAllowBrowser 를 켜 브라우저에서 API 키로 직접 호출합니다. 방문자가 개발자 도구로 키를 꺼내 쓸 수 있으니 서버(API 라우트)를 거쳐 호출하세요.',
        );
      }
      return;
    }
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
    if (!this.tainted(path) || isCurrentPageUrl(path.node) || isGuardedConditional(path, this.guards)) return false;
    const segments = stringSegments(path);
    if (!segments) return true;
    const prefix = leadingStatic(segments).trimStart();
    return !/[/?#:]/.test(prefix) || /^javascript:/i.test(prefix);
  }

  /** '/users/1' 처럼 고정된 같은 사이트 경로로 시작하거나 검증 조건으로 감싼 값인지 (//evil.com 제외) */
  private isSafeRelativePath(path: AnyPath): boolean {
    // new URL(next, req.url): 기준이 요청 자신의 주소면 첫 인자(next)가 같은 사이트 경로인지만 보면 된다
    const relative = sameOriginUrlInput(path);
    if (relative) return this.isSafeRelativePath(relative);
    if (isGuardedConditional(path, this.redirectGuards)) return true;
    // if (!ALLOWED.includes(next)) return res.redirect('/'); 처럼 같은 값을 if 문으로 검증 (SSRF 와 같은 기준)
    if (isUrlGuarded(path, path, (n) => this.isTrustedList(path, n))) return true;
    const segments = stringSegments(path);
    if (!segments) return false;
    const prefix = leadingStatic(segments);
    return prefix.length >= 2 && prefix.startsWith('/') && prefix[1] !== '/' && prefix[1] !== '\\';
  }

  // VS-REDIRECT (호출형)
  private checkRedirectCall(path: AnyPath, callee: Callee, args: AnyPath[]): void {
    const { fn, root } = callee;
    // next/navigation 의 redirect(url)·permanentRedirect(url): 서버 컴포넌트·서버 액션·클라이언트 렌더링 중 이동
    if (callee.module === 'next/navigation' && (fn === 'redirect' || fn === 'permanentRedirect')) {
      const target = args[0];
      if (target?.node && this.tainted(target) && !this.isSafeRelativePath(target)) {
        this.add('VS-REDIRECT', path.node, 'HIGH', `검증하지 않은 사용자 입력 URL 로 ${fn}() 합니다.`);
      }
      return;
    }
    // Response.redirect(url, 302) 는 Fetch API 의 정적 메서드 (Route Handler·Cloudflare Workers·Deno)
    if (
      fn === 'redirect' &&
      root &&
      (RESPONSE_OBJECTS.has(root) || ['ctx', 'NextResponse', 'Response', 'h'].includes(root))
    ) {
      // res.redirect(301, url) 은 상태 코드 뒤가, NextResponse.redirect(url, 303)·reply.redirect(url, 301) 은 첫 인자가 목적지
      const target = args.length > 1 && isNumericSafe(args[0] as AnyPath) ? args[args.length - 1] : args[0];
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
      if (body?.node && !isStaticValue(body) && !isConstantExpression(body)) {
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
      } else if (code?.node && this.sandboxEvaluatesInput(code, args[1])) {
        this.add(
          'VS-EVAL',
          path.node,
          'HIGH',
          `vm.${fn}() 샌드박스 안에서 사용자 입력을 eval 계열 함수로 실행합니다. vm 은 보안 경계가 아닙니다.`,
        );
      }
      return;
    }
    // mathjs.eval 은 v6 이전 API 이고, 3.10.1 미만은 수식으로 원격 코드 실행이 가능했다 (최신 evaluate 는 제외).
    if (module === 'mathjs' && fn === 'eval' && code?.node && !isStaticValue(code)) {
      const tainted = this.tainted(code);
      this.add(
        'VS-EVAL',
        path.node,
        tainted ? 'HIGH' : 'MEDIUM',
        `mathjs.eval 로 ${tainted ? '사용자 입력' : '동적'} 수식을 평가합니다. 구버전 mathjs 는 수식으로 원격 코드 실행이 가능하니 최신 버전의 evaluate 로 바꾸세요.`,
      );
      return;
    }
    // notevil·safe-eval 처럼 "안전한 eval" 라이브러리도 탈출 사례가 있어 사용자 입력 실행은 위험하다.
    if (module === 'safe-eval' && code?.node && !isStaticValue(code)) {
      const tainted = this.tainted(code);
      this.add(
        'VS-EVAL',
        path.node,
        tainted ? 'HIGH' : 'MEDIUM',
        `샌드박스 eval 라이브러리로 ${tainted ? '사용자 입력' : '동적 문자열'}을 실행합니다. 샌드박스 탈출이 알려져 있어 eval 과 같은 위험입니다.`,
      );
    }
  }

  /**
   * vm.runInContext('safeEval(orderLinesData)', sandbox) 처럼 코드는 고정이어도
   * 샌드박스에 넣은 eval 계열 함수에 사용자 입력을 넘기는지 (코드 문자열을 따로 구문 분석해 확인).
   */
  private sandboxEvaluatesInput(code: AnyPath, context: AnyPath | undefined): boolean {
    const segments = stringSegments(code);
    const sandbox = contextObject(context);
    if (!segments || dynamicPaths(segments).length > 0 || !sandbox) return false;
    const values = new Map<string, AnyPath>();
    for (const prop of sandbox.get('properties') as AnyPath[]) {
      const key = prop.isObjectProperty() && !prop.node.computed ? propName(prop.node.key) : null;
      if (key) values.set(key, prop.get('value') as AnyPath);
    }
    let ast: t.File;
    try {
      ast = parse(staticText(segments), { sourceType: 'script', errorRecovery: true }) as unknown as t.File;
    } catch {
      return false;
    }
    let found = false;
    traverse(ast, {
      CallExpression: (p) => {
        const { callee, arguments: callArgs } = p.node;
        if (found || callee.type !== 'Identifier' || !/eval|function/i.test(callee.name)) return;
        found = callArgs.some((a) => a.type === 'Identifier' && this.tainted(values.get(a.name)));
      },
    });
    return found;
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
    // const { NEXT_PUBLIC_OPENAI_API_KEY } = process.env
    if (node.id.type === 'ObjectPattern' && node.init && isEnvObject(node.init)) {
      for (const prop of node.id.properties) {
        if (prop.type !== 'ObjectProperty' || prop.computed) continue;
        const name = propName(prop.key);
        if (name && exposedSecretEnv(name)) this.reportClientSecret(name, prop);
      }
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

/** process.env·import.meta.env 객체인지 */
function isEnvObject(node: t.Node): boolean {
  const chain = memberChain(node);
  if (chain?.length === 2 && chain[0] === 'process' && chain[1] === 'env') return true;
  return node.type === 'MemberExpression' && node.object.type === 'MetaProperty' && propertyName(node) === 'env';
}

/** process.env.X·process.env['X']·import.meta.env.X 의 X */
function envVariableName(node: t.Node): string | null {
  if (node.type !== 'MemberExpression' && node.type !== 'OptionalMemberExpression') return null;
  const name = propertyName(node);
  return name && isEnvObject(node.object) ? name : null;
}

/** 브라우저 번들에 들어가지 않는 서버 전용 위치 (API 라우트·서버 폴더·미들웨어·*.server.ts) */
const SERVER_PATH =
  /(^|\/)(?:pages\/api|app\/api|api|server|functions)\/|(^|\/)(?:route|middleware)\.[cm]?[jt]s$|\.server\.[cm]?[jt]sx?$/i;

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

/**
 * @param project 스캔 전체에서 모은 정보 (다른 마이그레이션 파일에서 RLS 를 켠 테이블 등). 없으면 파일 하나만 보고 판단한다.
 */
export function analyzeSource(
  path: string,
  content: string,
  language: Language,
  project?: ProjectContext,
): AnalysisResult {
  // 테스트·번역 파일은 예시 계정·화면 문구가 많아 실제 키 형식(토큰·PEM 등)만 시크릿으로 본다.
  const namedSecrets = !skipsNamedSecrets(path);
  const secretFindings = secretTokenFindings(content, language, namedSecrets);
  const secretLines = new Set(secretFindings.map((f) => f.startLine));
  if (language === 'html') return analyzeHtml(path, content, secretFindings, secretLines, namedSecrets);
  if (!isAstLanguage(language)) {
    return { findings: dedupe([...secretFindings, ...configFileFindings(path, content, project)]), parseError: null };
  }

  const options = parserOptions(path, language, true);
  const result = analyzeScript(
    content,
    options,
    secretLines,
    namedSecrets,
    SERVER_PATH.test(path),
    (NEXT_APP_FILE.exec(path)?.[3] as NextAppFile | undefined) ?? null,
  );
  return { findings: dedupe([...secretFindings, ...result.findings]), parseError: result.parseError };
}

/** Next.js App Router 의 page·layout·route 파일: 동적 경로 params 를 받는다 (page 는 searchParams 도) */
const NEXT_APP_FILE = /(^|[\\/])app[\\/](.+[\\/])?(page|layout|route)\.[cm]?[jt]sx?$/;
type NextAppFile = 'page' | 'layout' | 'route';
/** Route Handler 로 export 하는 HTTP 메서드 함수 이름 */
const ROUTE_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);

const hasUseServer = (directives: t.Directive[]) => directives.some((d) => d.value.value === 'use server');

/** 패턴 안의 모든 식별자: { a, b: { c } }, [d], e = 1, ...f */
function patternIdentifiers(node: t.Node | null | undefined, out: Set<t.Node>): void {
  if (!node) return;
  if (node.type === 'Identifier') out.add(node);
  else if (node.type === 'AssignmentPattern') patternIdentifiers(node.left, out);
  else if (node.type === 'RestElement') patternIdentifiers(node.argument, out);
  else if (node.type === 'ArrayPattern') for (const element of node.elements) patternIdentifiers(element, out);
  else if (node.type === 'ObjectPattern') {
    for (const prop of node.properties) patternIdentifiers(prop.type === 'RestElement' ? prop : prop.value, out);
  }
}

/**
 * Next.js 입력 출처를 찾는다.
 * - page 파일의 기본 export 함수·generateMetadata: searchParams prop (Promise 를 await 한 값 포함, 구조 분해·props.searchParams)
 * - 서버 액션: 'use server' 파일에서 export 한 함수, 본문에 'use server' 가 있는 함수.
 *   브라우저가 인자를 정해 직접 호출하므로 FormData 뿐 아니라 모든 인자가 사용자 입력이다.
 */
function nextjsSources(ast: t.File, code: string, appFile: NextAppFile | null): FrameworkSources {
  const sources: FrameworkSources = { params: new Set(), props: new Map() };
  if (!appFile && !code.includes('use server')) return sources;
  const serverFile = hasUseServer(ast.program.directives);
  const pageFunctions = new Set<t.Node>();
  // props 매개변수에서 입력인 속성을 표시한다: ({ params }) 의 params 는 값 전체, (props) 는 props.params 만
  const markProps = (param: t.Node | undefined, keys: string[]) => {
    const target = param?.type === 'AssignmentPattern' ? param.left : param;
    if (target?.type === 'Identifier') sources.props.set(target, new Set(keys));
    if (target?.type !== 'ObjectPattern') return;
    for (const prop of target.properties) {
      const key =
        prop.type === 'ObjectProperty' && !prop.computed && prop.key.type === 'Identifier' ? prop.key.name : '';
      if (keys.includes(key)) patternIdentifiers((prop as t.ObjectProperty).value, sources.params);
    }
  };
  traverse(ast, {
    ExportDefaultDeclaration(path) {
      const decl = path.node.declaration;
      if (decl.type !== 'Identifier') return void pageFunctions.add(decl);
      // export default Page
      const binding = path.scope.getBinding(decl.name)?.path;
      if (binding?.isFunctionDeclaration()) pageFunctions.add(binding.node);
      else if (binding?.isVariableDeclarator() && binding.node.init) pageFunctions.add(binding.node.init);
    },
  });
  traverse(ast, {
    Function(path) {
      const fn = path.node;
      const exported =
        path.parentPath?.isExportNamedDeclaration() ||
        path.parentPath?.isExportDefaultDeclaration() ||
        (path.parentPath?.isVariableDeclarator() &&
          !!path.parentPath.parentPath?.parentPath?.isExportNamedDeclaration());
      const inlineAction = fn.body.type === 'BlockStatement' && hasUseServer(fn.body.directives);
      if (inlineAction || (serverFile && exported))
        for (const param of fn.params) patternIdentifiers(param, sources.params);
      const declarator = path.parentPath?.isVariableDeclarator()
        ? (path.parentPath.node as t.VariableDeclarator)
        : null;
      const name =
        fn.type === 'FunctionDeclaration'
          ? fn.id?.name
          : declarator?.id.type === 'Identifier'
            ? declarator.id.name
            : '';
      // Route Handler: export async function GET(request, { params }) — 두 번째 인자의 params
      if (appFile === 'route') {
        if (exported && ROUTE_METHODS.has(name ?? '')) markProps(fn.params[1], ['params']);
        return;
      }
      if (!appFile || (!pageFunctions.has(fn) && !(name === 'generateMetadata' && exported))) return;
      markProps(fn.params[0], appFile === 'page' ? ['searchParams', 'params'] : ['params']);
    },
  });
  return sources;
}

/** JS 코드 한 덩어리를 AST 로 분석한다 (실패하면 사유만 돌려줌). */
function analyzeScript(
  code: string,
  options: ParserOptions,
  secretLines: Set<number>,
  namedSecrets: boolean,
  serverOnly = false,
  appFile: NextAppFile | null = null,
): AnalysisResult {
  let ast: t.File;
  try {
    ast = parse(code, options) as unknown as t.File;
  } catch (error) {
    return { findings: [], parseError: `구문 분석 실패: ${(error as Error).message}` };
  }
  try {
    const sources = nextjsSources(ast, code, appFile);
    const analyzer = new FileAnalyzer(collectImports(ast), secretLines, namedSecrets, serverOnly, sources);
    traverse(ast, {
      MemberExpression: (p) => analyzer.memberExpression(p as AnyPath),
      OptionalMemberExpression: (p) => analyzer.memberExpression(p as AnyPath),
      ImportDeclaration: (p) => analyzer.importDeclaration(p as AnyPath),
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
/** <%= x %>·{{ x }}·{% … %} 같은 서버 템플릿 태그 (EJS·Handlebars·swig·nunjucks) */
const TEMPLATE_TAG = /<%[\s\S]*?%>|\{\{[\s\S]*?\}\}|\{%[\s\S]*?%\}/g;

/** <script> 안의 템플릿 태그를 같은 길이의 식별자(____)로 바꿔 JS 로 구문 분석되게 한다 (줄바꿈·위치 유지). */
const neutralizeTemplateTags = (code: string) => code.replace(TEMPLATE_TAG, (tag) => tag.replace(/[^\r\n]/g, '_'));

/** 템플릿 엔진별 "이스케이프 없이 출력" 문법. 식은 첫 번째로 잡힌 그룹 */
const RAW_OUTPUTS: Array<{
  files: RegExp;
  pattern: RegExp;
  engine: string;
  show: (e: string) => string;
  safe: string;
}> = [
  {
    files: /\.ejs$/i,
    pattern: /<%-([\s\S]*?)[-_]?%>/g,
    engine: 'EJS',
    show: (e) => `<%- ${e} %>`,
    safe: '<%= %>',
  },
  {
    files: /\.(?:hbs|handlebars)$/i,
    pattern: /\{\{\{\s*([\s\S]*?)\s*\}\}\}|\{\{&\s*([\s\S]*?)\s*\}\}/g,
    engine: 'Handlebars',
    show: (e) => `{{{ ${e} }}}`,
    safe: '{{ }}',
  },
  {
    files: /\.(?:pug|jade)$/i,
    pattern: /!\{([^}\n]*)\}|^[ \t]*(?:[\w.#][\w.#:-]*(?:\([^)\n]*\))?)?!=[ \t]*([^\n]+)$/gm,
    engine: 'Pug',
    show: (e) => `!{${e}}`,
    safe: '#{} 또는 =',
  },
  {
    files: /\.(?:html?|njk|nunjucks)$/i,
    pattern: /\{\{\s*([^{}]*?)\s*\|\s*safe\s*\}\}/g,
    engine: 'Nunjucks·swig',
    show: (e) => `{{ ${e} | safe }}`,
    safe: '| safe 없는 {{ }}',
  },
];
/** <%- include('header') %>·{{{ body }}} 처럼 템플릿 조각·레이아웃 본문을 그대로 넣는 관용 표현 */
const LAYOUT_OUTPUT = /^(?:include|partial|defineContent|contentFor)\s*\(|^>|^(?:body|content|script|style|yield)$/;

/** 서버 템플릿의 원문 출력(<%- %>·{{{ }}}·!{}·| safe)은 HTML 이스케이프를 건너뛴다. */
function templateRawOutputs(path: string, html: string): Finding[] {
  const syntax = RAW_OUTPUTS.find((r) => r.files.test(path));
  if (!syntax) return [];
  const lines = lineStarts(html);
  const rule = getRule('VS-XSS');
  const findings: Finding[] = [];
  for (const match of html.matchAll(syntax.pattern)) {
    const expression = (match[1] ?? match[2] ?? '').trim();
    if (!expression || LAYOUT_OUTPUT.test(expression) || /^(['"`]).*\1$/s.test(expression)) continue;
    const start = positionAt(lines, match.index ?? 0);
    const end = positionAt(lines, (match.index ?? 0) + match[0].length);
    findings.push({
      ruleCode: 'VS-XSS',
      severity: rule.severity,
      startLine: start.line,
      endLine: end.line,
      startCol: start.col,
      endCol: end.col,
      confidence: 'MEDIUM',
      message: `${syntax.engine} ${syntax.show(expression.slice(0, 60))} 는 HTML 이스케이프 없이 출력합니다. 사용자 데이터는 ${syntax.safe} 로 출력하세요.`,
    });
  }
  return findings;
}

export function htmlCodeSegments(html: string): HtmlCodeSegment[] {
  const htmlLines = lineStarts(html);
  const segments: HtmlCodeSegment[] = extractScriptBlocks(html).map((block) => ({
    code: neutralizeTemplateTags(blankOutside(html, block.start, block.end)),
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
  const findings = [...secretFindings, ...templateRawOutputs(path, html)];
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
