/**
 * 함수 내부(intra-procedural) 오염 추적.
 * 사용자 입력 출처(req.query, location.search, await req.json() ...)에서 시작한 값이 변수·문자열 결합·전달 함수를 거쳐
 * 위험 함수 인자까지 흐르는지 판단한다. 숫자 변환·이스케이프 함수는 오염을 끊는 정화(sanitizer)로 본다.
 */
import type { NodePath } from '@babel/traverse';
import type * as t from '@babel/types';

// Babel 경로 타입은 노드 종류마다 달라 탐지 코드에서는 느슨한 타입을 쓴다.
// biome-ignore lint/suspicious/noExplicitAny: Babel NodePath 제네릭을 단순화
export type AnyPath = NodePath<any>;

const REQUEST_ROOTS = new Set(['req', 'request', 'ctx', 'context', 'event']);
const REQUEST_PROPS = new Set([
  'query',
  'body',
  'params',
  'headers',
  'cookies',
  'url',
  'originalUrl',
  'path',
  'hostname',
  'payload',
  'nextUrl',
  'searchParams',
  'queryStringParameters',
  'pathParameters',
  'rawBody',
  'files',
  'file',
]);
const DOCUMENT_SOURCES = new Set(['URL', 'documentURI', 'referrer', 'cookie', 'baseURI']);
/** React/Next 훅 중 URL 값을 돌려주는 것 */
const SOURCE_CALLS = new Set(['useSearchParams', 'useParams']);

const SANITIZER_NAMES = new Set([
  'parseInt',
  'parseFloat',
  'Number',
  'Boolean',
  'isNaN',
  'encodeURIComponent',
  'encodeURI',
  'escape',
  'escapeHtml',
  'escapeHTML',
  'htmlEscape',
  'escapeRegExp',
  'sanitize',
  'sanitizeHtml',
  'sanitizeUrl',
  'basename',
  'toInteger',
  'toNumber',
]);

/** 대상 문자열의 오염이 결과로 이어지는 메서드 */
const PASSTHROUGH_METHODS = new Set([
  'trim',
  'trimStart',
  'trimEnd',
  'toLowerCase',
  'toUpperCase',
  'toString',
  'valueOf',
  'slice',
  'substring',
  'substr',
  'replace',
  'replaceAll',
  'concat',
  'split',
  'join',
  'padStart',
  'padEnd',
  'normalize',
  'at',
  'get',
  'getAll',
]);
/** 인자의 오염이 결과로 이어지는 함수 */
const PASSTHROUGH_FUNCTIONS = new Set([
  'path.join',
  'path.resolve',
  'path.normalize',
  'path.format',
  'url.resolve',
  'url.format',
  'util.format',
  'String',
  'decodeURIComponent',
  'decodeURI',
  'unescape',
  'Buffer.from',
  'join',
  'resolve',
  'format',
]);
const PASSTHROUGH_CONSTRUCTORS = new Set(['URL', 'URLSearchParams', 'String']);

/** a.b.c → ['a','b','c'], a['x'] → ['a','x'], 동적 인덱스는 '*' */
export function memberChain(node: t.Node | null | undefined): string[] | null {
  const parts: string[] = [];
  let current: t.Node | null | undefined = node;
  while (current && (current.type === 'MemberExpression' || current.type === 'OptionalMemberExpression')) {
    const prop = current.property;
    if (!current.computed && prop.type === 'Identifier') parts.unshift(prop.name);
    else if (prop.type === 'StringLiteral') parts.unshift(prop.value);
    else parts.unshift('*');
    current = current.object;
  }
  if (!current) return null;
  if (current.type === 'Identifier') parts.unshift(current.name);
  else if (current.type === 'ThisExpression') parts.unshift('this');
  else return null;
  return parts;
}

/** a.b.c → 'c' (멤버 식의 마지막 속성 이름) */
export function propertyName(node: t.Node | null | undefined): string | null {
  if (node?.type !== 'MemberExpression' && node?.type !== 'OptionalMemberExpression') return null;
  const prop = node.property;
  if (!node.computed && prop.type === 'Identifier') return prop.name;
  if (prop.type === 'StringLiteral') return prop.value;
  return null;
}

/** res.status(200).send → 'res' 처럼 호출·멤버 체인의 가장 안쪽 식별자 */
export function rootName(node: t.Node | null | undefined): string | null {
  let current: t.Node | null | undefined = node;
  for (let i = 0; i < 20 && current; i++) {
    if (current.type === 'Identifier') return current.name;
    if (current.type === 'MemberExpression' || current.type === 'OptionalMemberExpression') current = current.object;
    else if (current.type === 'CallExpression' || current.type === 'OptionalCallExpression') current = current.callee;
    else return null;
  }
  return null;
}

export function isSourceChain(chain: string[]): boolean {
  const [root, second, third] = chain;
  if (!root || !second) return false;
  if (REQUEST_ROOTS.has(root)) {
    if (REQUEST_PROPS.has(second)) return true;
    if ((second === 'request' || second === 'req') && third && REQUEST_PROPS.has(third)) return true;
  }
  if (root === 'location') return true;
  if ((root === 'window' || root === 'document') && second === 'location') return true;
  if (root === 'document' && DOCUMENT_SOURCES.has(second)) return true;
  if (root === 'window' && second === 'name') return true;
  return false;
}

/** 요청 자신의 주소를 담는 속성: req.url·request.nextUrl (Next.js·Hono·SvelteKit 의 Request) */
const OWN_URL_PROPS = new Set(['url', 'nextUrl']);

/**
 * 이 사이트 자신의 주소인지: 서버의 요청 주소(req.url·request.nextUrl·c.req.url·event.request.url, 끝에 .origin·.href)나
 * 브라우저의 현재 페이지 주소(location·location.href·location.origin·document.URL·document.baseURI).
 * 경로·쿼리는 사용자 입력이지만 출처(호스트)는 사이트가 정하므로, new URL(고정 경로, 이 값) 은 같은 출처다.
 */
export function isOwnOriginUrl(node: t.Node | null | undefined): boolean {
  const chain = memberChain(node);
  if (!chain) return false;
  const last = chain[chain.length - 1] ?? '';
  const i = chain.findIndex(
    (part, k) => (part === 'req' || part === 'request') && OWN_URL_PROPS.has(chain[k + 1] ?? ''),
  );
  if (i === 0 || i === 1) {
    const rest = chain.slice(i + 2);
    return rest.length === 0 || (rest.length === 1 && (last === 'origin' || last === 'href'));
  }
  if (chain.length === 2 && chain[0] === 'document') return ['URL', 'documentURI', 'baseURI'].includes(last);
  const j = chain.indexOf('location');
  const onPage = j === 0 || (j === 1 && ['window', 'document', 'self'].includes(chain[0] ?? ''));
  return onPage && (j === chain.length - 1 || (j === chain.length - 2 && (last === 'href' || last === 'origin')));
}

/** 'https://api.example.com/x' 처럼 스킴이 있는 고정 주소: new URL(이 값, 기준) 은 기준을 무시한다 */
function isAbsoluteUrlValue(path: AnyPath | undefined): boolean {
  return !!path?.node && isStaticValue(path) && /^[a-z][a-z\d+.-]*:/i.test(literalText(path));
}

/** 구조 분해 패턴 안에서 식별자까지의 키 경로: ({ query: { to } }) 의 to → ['query', 'to'] */
export function patternKeys(pattern: t.Node | null | undefined, target: t.Identifier): string[] | null {
  if (!pattern) return null;
  if (pattern === target) return [];
  switch (pattern.type) {
    case 'ObjectPattern':
      for (const prop of pattern.properties) {
        if (prop.type === 'RestElement') {
          const rest = patternKeys(prop.argument, target);
          if (rest) return rest;
          continue;
        }
        const key =
          !prop.computed && prop.key.type === 'Identifier'
            ? prop.key.name
            : prop.key.type === 'StringLiteral'
              ? prop.key.value
              : '*';
        const inner = patternKeys(prop.value, target);
        if (inner) return [key, ...inner];
      }
      return null;
    case 'ArrayPattern':
      for (const element of pattern.elements) {
        const inner = patternKeys(element, target);
        if (inner) return ['*', ...inner];
      }
      return null;
    case 'AssignmentPattern':
      return patternKeys(pattern.left, target);
    default:
      return null;
  }
}

const RESPONSE_PARAMS = new Set(['res', 'response', 'reply', 'resp', 'h']);

function typeReferenceName(node: t.Node): string | null {
  const annotation = (node as { typeAnnotation?: t.Node | null }).typeAnnotation;
  if (annotation?.type !== 'TSTypeAnnotation') return null;
  const type = annotation.typeAnnotation;
  if (type.type !== 'TSTypeReference') return null;
  return type.typeName.type === 'Identifier'
    ? type.typeName.name
    : type.typeName.type === 'TSQualifiedName'
      ? type.typeName.right.name
      : null;
}

/**
 * 요청 핸들러의 첫 매개변수를 구조 분해한 값이 요청 입력(query·body·params …)인지.
 * 핸들러 판단: 타입이 …Request 이거나, 두 번째 매개변수 이름이 res·reply 등인 함수.
 */
function destructuredRequestChain(param: AnyPath, identifier: t.Identifier): string[] | null {
  const fn = param.parentPath;
  if (!fn?.isFunction()) return null;
  const params = (fn.node as t.Function).params;
  if (params[0] !== param.node) return null;
  const pattern = param.node.type === 'AssignmentPattern' ? (param.node as t.AssignmentPattern).left : param.node;
  if (pattern.type !== 'ObjectPattern') return null;
  const second = params[1];
  const isHandler =
    /Request$/.test(typeReferenceName(pattern) ?? '') ||
    (second?.type === 'Identifier' && RESPONSE_PARAMS.has(second.name));
  const keys = isHandler ? patternKeys(pattern, identifier) : null;
  return keys?.length && isSourceChain(['req', ...keys]) ? ['req', ...keys] : null;
}

const isDestructuredRequestParam = (param: AnyPath, identifier: t.Identifier): boolean =>
  destructuredRequestChain(param, identifier) !== null;

/** Fetch API Request 의 본문 읽기 메서드 (Next.js Route Handler·Hono·SvelteKit·Remix) */
const BODY_READ_METHODS = new Set(['json', 'formData', 'text']);

/**
 * 요청 본문을 읽는 호출이면 메서드 이름: req.json(), request.formData(), event.request.text(), c.req.json(),
 * (r: NextRequest) 의 r.json(). 인자가 있는 c.json(data) 는 Hono 의 응답 함수이고,
 * 서버가 보낸 fetch 의 응답(res.json())은 요청 객체가 아니므로 제외한다.
 */
export function requestBodyRead(rawPath: AnyPath | null | undefined): string | null {
  if (!rawPath?.node) return null;
  const path = unwrap(rawPath);
  const node = path.node as t.Node;
  if ((node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') || node.arguments.length > 0) {
    return null;
  }
  const callee = node.callee;
  const method = propertyName(callee);
  if (!method || !BODY_READ_METHODS.has(method)) return null;
  const chain = memberChain((callee as t.MemberExpression | t.OptionalMemberExpression).object);
  const [root, second] = chain ?? [];
  if (!root || (chain?.length ?? 0) > 2) return null;
  if (second) return second === 'req' || second === 'request' ? method : null;
  if (REQUEST_ROOTS.has(root)) return method;
  const binding = path.scope.getBinding(root);
  return binding?.kind === 'param' && /Request$/.test(typeReferenceName(binding.identifier) ?? '') ? method : null;
}

/**
 * 가공 없이 꺼낸 요청 값의 경로: req.body.id → ['req','body','id'].
 * const { id } = req.body, ({ body }: Request) 의 body.id 처럼 변수·구조 분해를 따라가고,
 * String()·템플릿·메서드 호출로 가공한 값이면 null (객체가 그대로 들어올 수 없으므로).
 */
export function requestChain(rawPath: AnyPath | null | undefined, depth = 0): string[] | null {
  if (!rawPath?.node || depth > 4) return null;
  const path = unwrap(rawPath);
  const node = path.node as t.Node;
  if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') {
    const chain = memberChain(node);
    if (!chain) return null;
    if (isSourceChain(chain)) return chain;
    let root: AnyPath = path;
    while (root.isMemberExpression() || root.isOptionalMemberExpression()) root = root.get('object') as AnyPath;
    const base = requestChain(root, depth + 1);
    return base ? [...base, ...chain.slice(1)] : null;
  }
  // await req.json() 은 파싱된 JSON 본문(req.body)이라 객체가 들어올 수 있다. formData()·text() 의 값은 항상 문자열이다.
  if (node.type === 'AwaitExpression') {
    return requestBodyRead(path.get('argument') as AnyPath) === 'json' ? ['req', 'body'] : null;
  }
  if (node.type !== 'Identifier') return null;
  const binding = path.scope.getBinding(node.name);
  if (!binding) return null;
  const decl = binding.path as AnyPath;
  if (binding.kind === 'param') return destructuredRequestChain(decl, binding.identifier);
  if (!decl.isVariableDeclarator()) return null;
  const init = decl.get('init') as AnyPath;
  if (!init.node) return null;
  const keys = patternKeys((decl.node as t.VariableDeclarator).id, binding.identifier) ?? [];
  const base = requestChain(init, depth + 1);
  if (base) return [...base, ...keys];
  // const { query } = req
  const chain = memberChain(unwrap(init).node);
  return chain && isSourceChain([...chain, ...keys]) ? [...chain, ...keys] : null;
}

export function calleeChain(callee: t.Node): string[] | null {
  if (callee.type === 'Identifier') return [callee.name];
  return memberChain(callee);
}

export function isSanitizerCall(node: t.Node): boolean {
  if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return false;
  const chain = calleeChain(node.callee);
  if (!chain) return false;
  const last = chain[chain.length - 1] ?? '';
  if (chain[0] === 'Math') return true;
  return SANITIZER_NAMES.has(last) || /^(?:escape|sanitize)/i.test(last);
}

function unwrap(path: AnyPath): AnyPath {
  let current = path;
  for (let i = 0; i < 10; i++) {
    const type = current.node?.type;
    if (
      type === 'TSAsExpression' ||
      type === 'TSNonNullExpression' ||
      type === 'TSSatisfiesExpression' ||
      type === 'TSTypeAssertion' ||
      type === 'ParenthesizedExpression' ||
      type === 'TypeCastExpression'
    ) {
      current = current.get('expression') as AnyPath;
    } else break;
  }
  return current;
}

/** 파일마다 찾은 프레임워크 입력 출처 (analyzer 가 파일 경로·'use server' 지시문으로 판단해 넘긴다) */
export interface FrameworkSources {
  /** 값 전체가 사용자 입력인 매개변수: 서버 액션의 인자, page 의 ({ searchParams, params }) */
  params: Set<t.Node>;
  /** 일부 속성만 사용자 입력인 매개변수와 그 속성: (props) => props.searchParams, (req, context) => context.params */
  props: Map<t.Node, Set<string>>;
}

export class TaintTracker {
  private readonly cache = new WeakMap<t.Node, boolean>();

  constructor(private readonly sources: FrameworkSources = { params: new Set(), props: new Map() }) {}

  /** req.query.x 같은 요청 출처이거나, page·route 매개변수의 입력 속성 (props.searchParams.q·context.params.id) */
  private isSource(path: AnyPath, chain: string[]): boolean {
    if (isSourceChain(chain)) return true;
    const [root, second] = chain;
    const binding = root && second ? path.scope.getBinding(root) : undefined;
    return !!binding && !!second && !!this.sources.props.get(binding.identifier)?.has(second);
  }

  isTainted(path: AnyPath | null | undefined): boolean {
    if (!path?.node) return false;
    return this.check(path, 0, new Set());
  }

  private check(rawPath: AnyPath, depth: number, seen: Set<t.Node>): boolean {
    const path = unwrap(rawPath);
    const node = path.node as t.Node | null;
    if (!node || depth > 12) return false;
    const cached = this.cache.get(node);
    if (cached !== undefined) return cached;
    const result = this.compute(path, node, depth, seen);
    this.cache.set(node, result);
    return result;
  }

  private any(paths: AnyPath[], depth: number, seen: Set<t.Node>): boolean {
    return paths.some((p) => this.check(p, depth + 1, seen));
  }

  private compute(path: AnyPath, node: t.Node, depth: number, seen: Set<t.Node>): boolean {
    switch (node.type) {
      case 'Identifier':
        return this.identifier(path, node, depth, seen);
      case 'MemberExpression':
      case 'OptionalMemberExpression': {
        const chain = memberChain(node);
        if (chain && this.isSource(path, chain)) return true;
        return this.check(path.get('object') as AnyPath, depth + 1, seen);
      }
      case 'TemplateLiteral':
        return this.any(path.get('expressions') as AnyPath[], depth, seen);
      case 'BinaryExpression':
        return (
          node.operator === '+' &&
          (this.check(path.get('left') as AnyPath, depth + 1, seen) ||
            this.check(path.get('right') as AnyPath, depth + 1, seen))
        );
      case 'LogicalExpression':
        return (
          this.check(path.get('left') as AnyPath, depth + 1, seen) ||
          this.check(path.get('right') as AnyPath, depth + 1, seen)
        );
      case 'ConditionalExpression':
        return (
          this.check(path.get('consequent') as AnyPath, depth + 1, seen) ||
          this.check(path.get('alternate') as AnyPath, depth + 1, seen)
        );
      case 'AssignmentExpression':
        return this.check(path.get('right') as AnyPath, depth + 1, seen);
      case 'SequenceExpression': {
        const expressions = path.get('expressions') as AnyPath[];
        const last = expressions[expressions.length - 1];
        return last ? this.check(last, depth + 1, seen) : false;
      }
      case 'AwaitExpression':
      case 'SpreadElement':
        return this.check(path.get('argument') as AnyPath, depth + 1, seen);
      case 'ArrayExpression':
        return this.any(
          (path.get('elements') as AnyPath[]).filter((p) => p.node),
          depth,
          seen,
        );
      case 'CallExpression':
      case 'OptionalCallExpression':
        return this.call(path, node, depth, seen);
      case 'NewExpression': {
        const callee = node.callee;
        if (callee.type !== 'Identifier' || !PASSTHROUGH_CONSTRUCTORS.has(callee.name)) return false;
        const args = path.get('arguments') as AnyPath[];
        // new URL(경로, 기준): 경로가 'https://…' 처럼 절대 주소면 기준은 무시되고, 상대 경로면 기준의 호스트로 간다.
        // 기준이 사이트 자신의 주소(request.url·location.href)면 같은 출처이고, 요청 값(body.base)이면 공격자가 호스트를 정한다.
        if (callee.name === 'URL') {
          const [first, base] = args;
          if (first && !isStaticValue(first) && this.check(first, depth + 1, seen)) return true;
          if (!base?.node || isAbsoluteUrlValue(first) || isOwnOriginUrl(base.node)) return false;
          return this.check(base, depth + 1, seen);
        }
        return this.any(args, depth, seen);
      }
      default:
        return false;
    }
  }

  private identifier(path: AnyPath, node: t.Identifier, depth: number, seen: Set<t.Node>): boolean {
    const binding = path.scope.getBinding(node.name);
    if (!binding || seen.has(binding.identifier)) return false;
    seen.add(binding.identifier);

    const decl = binding.path as AnyPath;
    // ({ query }: Request, res) => … 처럼 요청 객체를 매개변수에서 바로 구조 분해
    if (binding.kind === 'param' && isDestructuredRequestParam(decl, binding.identifier)) return true;
    // 서버 액션의 인자, page 의 ({ searchParams })
    if (binding.kind === 'param' && this.sources.params.has(binding.identifier)) return true;
    if (decl.isVariableDeclarator()) {
      const init = decl.get('init') as AnyPath;
      if (init.node && this.check(init, depth + 1, seen)) return true;
      // const { query } = req → req.query, const { searchParams } = props
      const keys = patternKeys((decl.node as t.VariableDeclarator).id, binding.identifier);
      const base = init.node ? memberChain(init.node) : null;
      if (keys?.length && base && this.isSource(init, [...base, ...keys])) return true;
      // for (const item of req.body.items)
      const loop = decl.parentPath?.parentPath as AnyPath | null;
      if (!init.node && loop && (loop.isForOfStatement() || loop.isForInStatement())) {
        if (this.check(loop.get('right') as AnyPath, depth + 1, seen)) return true;
      }
    }
    for (const violation of binding.constantViolations as AnyPath[]) {
      if (violation.isAssignmentExpression() && this.check(violation.get('right') as AnyPath, depth + 1, seen)) {
        return true;
      }
    }
    return false;
  }

  private call(path: AnyPath, node: t.CallExpression | t.OptionalCallExpression, depth: number, seen: Set<t.Node>) {
    const callee = node.callee;
    if (callee.type === 'Identifier' && SOURCE_CALLS.has(callee.name)) return true;
    // await req.json()·formData()·text(): 변수에 담거나 구조 분해해도 이 호출까지 거슬러 올라와 오염으로 본다.
    if (requestBodyRead(path)) return true;
    if (isSanitizerCall(node)) return false;

    const args = path.get('arguments') as AnyPath[];
    const chain = calleeChain(callee);
    // path.join(...) 처럼 이름이 정확히 일치하는 전달 함수를 먼저 본다. (배열 .join 과 구분)
    if (chain && PASSTHROUGH_FUNCTIONS.has(chain.join('.'))) return this.any(args, depth, seen);
    if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') {
      // new URLSearchParams(x).get('a') 처럼 체인 시작이 식별자가 아니어도 메서드 이름은 속성에서 얻는다.
      const method = propertyName(callee);
      if (method && PASSTHROUGH_METHODS.has(method)) {
        const calleePath = path.get('callee') as AnyPath;
        if (this.check(calleePath.get('object') as AnyPath, depth + 1, seen)) return true;
        return method === 'concat' ? this.any(args, depth, seen) : false;
      }
    }
    return false;
  }
}

// ── 문자열 구성 분석 (SQL·URL·경로 검사용) ─────────────────

export type Segment = { kind: 'static'; text: string } | { kind: 'dynamic'; path: AnyPath };

/** process.env.* 는 운영자가 정하는 설정이므로 공격자 입력으로 보지 않는다. */
function isEnvMember(node: t.Node): boolean {
  const chain = memberChain(node);
  return !!chain && chain[0] === 'process' && chain[1] === 'env';
}

/** 리터럴·상수·환경 변수처럼 공격자가 바꿀 수 없는 값인지 */
export function isStaticValue(rawPath: AnyPath | null | undefined, depth = 0): boolean {
  if (!rawPath?.node || depth > 5) return false;
  const path = unwrap(rawPath);
  const node = path.node as t.Node;
  switch (node.type) {
    case 'StringLiteral':
    case 'NumericLiteral':
    case 'BooleanLiteral':
    case 'NullLiteral':
    case 'BigIntLiteral':
      return true;
    case 'TemplateLiteral':
      return (path.get('expressions') as AnyPath[]).every((p) => isStaticValue(p, depth + 1));
    case 'BinaryExpression':
      return (
        isStaticValue(path.get('left') as AnyPath, depth + 1) && isStaticValue(path.get('right') as AnyPath, depth + 1)
      );
    case 'MemberExpression':
      return isEnvMember(node);
    case 'Identifier': {
      if (node.name === 'undefined') return true;
      const binding = path.scope.getBinding(node.name);
      if (!binding || !binding.constant) return false;
      const decl = binding.path as AnyPath;
      if (!decl.isVariableDeclarator()) return false;
      const init = decl.get('init') as AnyPath;
      return !!init.node && isStaticValue(init, depth + 1);
    }
    default:
      return false;
  }
}

function literalText(path: AnyPath): string {
  const node = unwrap(path).node as t.Node;
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'NumericLiteral') return String(node.value);
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) {
    return node.quasis.map((q) => q.value.cooked ?? q.value.raw).join('');
  }
  if (node.type === 'Identifier') {
    const binding = path.scope.getBinding(node.name);
    const decl = binding?.path as AnyPath | undefined;
    if (decl?.isVariableDeclarator()) {
      const init = decl.get('init') as AnyPath;
      if (init.node) return literalText(init);
    }
  }
  return '';
}

function pushSegments(rawPath: AnyPath, out: Segment[], depth: number): void {
  const path = unwrap(rawPath);
  const node = path.node as t.Node;
  if (depth > 20) {
    out.push({ kind: 'dynamic', path });
    return;
  }
  if (node.type === 'TemplateLiteral') {
    const expressions = path.get('expressions') as AnyPath[];
    node.quasis.forEach((quasi, i) => {
      out.push({ kind: 'static', text: quasi.value.cooked ?? quasi.value.raw });
      const expr = expressions[i];
      if (expr) pushSegments(expr, out, depth + 1);
    });
    return;
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    pushSegments(path.get('left') as AnyPath, out, depth + 1);
    pushSegments(path.get('right') as AnyPath, out, depth + 1);
    return;
  }
  if (isStaticValue(path)) {
    out.push({ kind: 'static', text: literalText(path) });
    return;
  }
  out.push({ kind: 'dynamic', path });
}

/**
 * 문자열 식을 정적 조각과 동적 조각으로 나눈다.
 * 식별자는 초기값과 `+=` 재할당까지 따라간다. 문자열 구성이 아니면 null.
 */
export function stringSegments(rawPath: AnyPath | null | undefined, depth = 0): Segment[] | null {
  if (!rawPath?.node || depth > 3) return null;
  const path = unwrap(rawPath);
  const node = path.node as t.Node;

  if (node.type === 'Identifier') {
    const binding = path.scope.getBinding(node.name);
    const decl = binding?.path as AnyPath | undefined;
    if (!binding || !decl?.isVariableDeclarator()) return null;
    const init = decl.get('init') as AnyPath;
    const base = init.node ? stringSegments(init, depth + 1) : null;
    if (!base) return null;
    for (const violation of binding.constantViolations as AnyPath[]) {
      if (violation.isAssignmentExpression() && violation.node.operator === '+=') {
        pushSegments(violation.get('right') as AnyPath, base, 0);
      }
    }
    return base;
  }
  if (node.type === 'TemplateLiteral' || (node.type === 'BinaryExpression' && node.operator === '+')) {
    const out: Segment[] = [];
    pushSegments(path, out, 0);
    return out;
  }
  if (node.type === 'StringLiteral') return [{ kind: 'static', text: node.value }];
  return null;
}

export const staticText = (segments: Segment[]): string =>
  segments.map((s) => (s.kind === 'static' ? s.text : ' ? ')).join('');

/** 첫 동적 조각 앞까지의 정적 접두어 */
export function leadingStatic(segments: Segment[]): string {
  let text = '';
  for (const segment of segments) {
    if (segment.kind === 'dynamic') break;
    text += segment.text;
  }
  return text;
}

export const dynamicPaths = (segments: Segment[]): AnyPath[] =>
  segments.flatMap((s) => (s.kind === 'dynamic' ? [s.path] : []));

// ── 허용 목록 검증 공통 기준 (VS-PATH·VS-SSRF·VS-REDIRECT) ─────────

/** 검증 조건의 방향: 참일 때 안전한지, 거짓일 때 안전한지 */
export type Polarity = 'safe-if-true' | 'safe-if-false';
export const flip = (p: Polarity | null): Polarity | null =>
  p === 'safe-if-true' ? 'safe-if-false' : p === 'safe-if-false' ? 'safe-if-true' : null;

/** 허용 목록으로 값을 제한한다고 볼 수 있는 검사 함수 이름 (isAllowedHost·checkWhitelist·isTrustedUrl) */
const ALLOWLIST_NAME = /allow|whitelist|trusted/i;
/** 뜻이 반대인 이름: 참이면 위험한 값이다 (isDisallowedHost·isNotAllowedPath·isUntrustedUrl) */
const DENYLIST_NAME = /disallow|not_?allow|not_?whitelist|untrusted/i;
/** 목록에 들어 있는지 보는 메서드. 목록이 고정 목록일 때만 검증으로 본다 */
const LIST_METHODS = new Set(['includes', 'has', 'some', 'every']);

export interface GuardContext {
  /** 규칙이 검사하는 값(경로·URL)을 가리키는 식인지 */
  isSubject: (node: t.Node) => boolean;
  /** 사용자 입력이 섞이지 않고 같은 함수 안에서 바뀌지 않는 고정 목록인지 */
  isTrustedList: (node: t.Node) => boolean;
  /**
   * 이름으로 판단하는 검사 함수(isAllowedHost)를 믿을지. 같은 파일에 정의한 함수만 믿는다:
   * 다른 모듈에서 가져온 함수(security.isRedirectAllowed)는 구현을 볼 수 없고,
   * 허용 목록이라면서 부분 문자열만 보는 구현이 흔하다 (Juice Shop 리다이렉트 챌린지).
   */
  trustsNamedCheck: (callee: t.Node) => boolean;
}

/**
 * 허용 목록 검사 호출의 방향 (경로·URL·리다이렉트 검증이 함께 쓴다).
 * - 이름에 allow·whitelist·trusted 가 든 함수(isAllowedHost(x)): 참이면 안전 (같은 파일에 정의한 함수만, trustsNamedCheck)
 * - disallow·untrusted 처럼 뜻이 반대인 이름(isDisallowedHost(x)): 참이면 위험, 즉 거짓이면 안전 (같은 조건)
 * - LIST.includes(x)·has·some·every: LIST 가 고정 목록일 때만 참이면 안전 (body.allowlist 등은 제외)
 * isString·isValidUrl·checkPath 처럼 형식만 보는 함수는 is·validate·check 로 시작해도 검증으로 보지 않는다.
 */
export function allowlistCallPolarity(node: t.Node, ctx: GuardContext): Polarity | null {
  if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return null;
  const callee = node.callee;
  const name = callee.type === 'Identifier' ? callee.name : propertyName(callee);
  if (!name || !(node.arguments as t.Node[]).some(ctx.isSubject)) return null;
  if (LIST_METHODS.has(name)) {
    const list =
      callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression' ? callee.object : null;
    return list && ctx.isTrustedList(list) ? 'safe-if-true' : null;
  }
  if (!ctx.trustsNamedCheck(callee)) return null;
  if (DENYLIST_NAME.test(name)) return 'safe-if-false';
  return ALLOWLIST_NAME.test(name) ? 'safe-if-true' : null;
}

/**
 * 조건식 전체의 방향: !·&&·|| 를 풀어 검증 조건의 방향을 합친다 (a && b 가 참이면 둘 다 참, a || b 가 거짓이면 둘 다 거짓).
 * const ok = u.origin === APP_ORIGIN; … ok ? x : '/' 처럼 조건을 담은 const 변수는 초기값까지 따라간다.
 */
function conditionPolarity(path: AnyPath, leaf: (p: AnyPath) => Polarity | null, depth = 0): Polarity | null {
  const node = path.node as t.Node;
  if (depth > 3) return null;
  if (node.type === 'ParenthesizedExpression') {
    return conditionPolarity(path.get('expression') as AnyPath, leaf, depth + 1);
  }
  if (node.type === 'UnaryExpression' && node.operator === '!') {
    return flip(conditionPolarity(path.get('argument') as AnyPath, leaf, depth + 1));
  }
  if (node.type === 'LogicalExpression' && node.operator !== '??') {
    const wanted: Polarity = node.operator === '&&' ? 'safe-if-true' : 'safe-if-false';
    const parts = [
      conditionPolarity(path.get('left') as AnyPath, leaf, depth + 1),
      conditionPolarity(path.get('right') as AnyPath, leaf, depth + 1),
    ];
    return parts.includes(wanted) ? wanted : null;
  }
  if (node.type === 'Identifier') {
    const binding = path.scope.getBinding(node.name);
    const init = binding?.kind === 'const' ? ((binding.path as AnyPath).get('init') as AnyPath | undefined) : undefined;
    return init?.node ? conditionPolarity(init, leaf, depth + 1) : null;
  }
  return leaf(path);
}

/** 고정 출처 접두어. 끝의 / 가 없으면 'https://hooks.slack.com' 이 hooks.slack.com.evil.com 도 통과시킨다. */
export const FIXED_ORIGIN = /^https?:\/\/[^/?#\s]+[/?#]/i;
const ORIGIN_PARTS = new Set(['origin', 'host', 'hostname']);

/**
 * u.origin === '고정 출처'·u.origin === location.origin 처럼 URL 파서로 해석한 출처를 고정값이나 사이트 자신의 출처와 비교하는지.
 * 파서는 /\evil.com·/<탭>/evil.com 도 evil.com 으로 해석하므로, 문자열 모양 검사와 달리 우회되지 않는다.
 */
function originComparison(path: AnyPath): Polarity | null {
  const node = path.node as t.Node;
  if (node.type !== 'BinaryExpression' || !['===', '==', '!==', '!='].includes(node.operator)) return null;
  const isOrigin = (p: AnyPath) => ORIGIN_PARTS.has(propertyName(p.node) ?? '');
  // location.origin·request.nextUrl.origin·new URL(request.url).origin
  const isOwnOrigin = (p: AnyPath) => {
    if (isOwnOriginUrl(p.node)) return true;
    if (!isOrigin(p)) return false;
    const object = unwrap(p.get('object') as AnyPath).node as t.Node;
    return (
      object.type === 'NewExpression' &&
      object.callee.type === 'Identifier' &&
      object.callee.name === 'URL' &&
      isOwnOriginUrl(object.arguments[0])
    );
  };
  const compared = (a: AnyPath, b: AnyPath) => isOrigin(a) && !isOwnOrigin(a) && (isStaticValue(b) || isOwnOrigin(b));
  const [left, right] = [path.get('left'), path.get('right')] as AnyPath[];
  if (!left || !right || (!compared(left, right) && !compared(right, left))) return null;
  return node.operator.startsWith('!') ? 'safe-if-false' : 'safe-if-true';
}

/** 값의 모양을 고정 접두어·정규식으로 확인하는 메서드 */
const SHAPE_METHODS = new Set(['startsWith', 'test', 'match']);

export interface ConditionalGuard {
  /** at 위치에서 본 node 가 고정 목록인지 (analyzer 가 오염 추적으로 판단) */
  isTrustedList: (at: AnyPath, node: t.Node) => boolean;
  isTainted: (path: AnyPath) => boolean;
  /**
   * startsWith·test·match 로 모양만 확인한 조건을 검증으로 볼지.
   * 'any': 링크 주소(javascript: 차단)·파일 이름처럼 모양으로 충분한 곳.
   * 'fixed-origin': 리다이렉트처럼 x.startsWith('/') && !x.startsWith('//') 가 /\evil.com·/<탭>/evil.com 으로
   * 우회되는 곳. startsWith('https://고정 출처/') 만 인정한다.
   */
  shapeChecks: 'any' | 'fixed-origin';
  /** at 위치에서 본 이름 기반 검사 함수를 믿을지 (GuardContext.trustsNamedCheck 와 같음) */
  trustsNamedCheck: (at: AnyPath, callee: t.Node) => boolean;
}

/**
 * `ALLOWED.includes(x) ? x : '/'` 처럼 검증 조건으로 감싼 값인지. 식별자는 초기값까지 따라간다.
 * 조건이 참일 때 안전하면 거짓 쪽이, 거짓일 때 안전하면 참 쪽이 사용자 입력이 아니어야 한다
 * (`isDisallowed(x) ? '/' : x` 는 안전, `ALLOWED.includes(x) ? '/' : x` 는 위험).
 * 인정하는 조건: 허용 목록(allowlistCallPolarity), URL 파서로 해석한 출처 비교(originComparison),
 * startsWith·test·match 모양 검사(guard.shapeChecks 에 따라). 휴리스틱이며 최종 판단은 AI 검증 단계가 한다.
 */
export function isGuardedConditional(rawPath: AnyPath | null | undefined, guard: ConditionalGuard, depth = 0): boolean {
  if (!rawPath?.node || depth > 3) return false;
  const path = unwrap(rawPath);
  const node = path.node as t.Node;
  if (node.type === 'Identifier') {
    const decl = path.scope.getBinding(node.name)?.path as AnyPath | undefined;
    if (!decl?.isVariableDeclarator()) return false;
    return isGuardedConditional(decl.get('init') as AnyPath, guard, depth + 1);
  }
  if (node.type !== 'ConditionalExpression') return false;
  // 삼항식은 어느 값을 검사했는지 따지지 않고, 검사 호출과 갈래의 방향만 본다
  const ctx: GuardContext = {
    isSubject: () => true,
    isTrustedList: (list) => guard.isTrustedList(path, list),
    trustsNamedCheck: (callee) => guard.trustsNamedCheck(path, callee),
  };
  const leaf = (p: AnyPath): Polarity | null => {
    const n = p.node as t.Node;
    if (n.type === 'BinaryExpression') return originComparison(p);
    if (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression') return null;
    const method = propertyName(n.callee) ?? '';
    if (!SHAPE_METHODS.has(method)) return allowlistCallPolarity(n, ctx);
    if (guard.shapeChecks === 'any') return 'safe-if-true';
    const prefix = (p.get('arguments') as AnyPath[])[0];
    const fixedOrigin = !!prefix && isStaticValue(prefix) && FIXED_ORIGIN.test(literalText(prefix));
    return method === 'startsWith' && fixedOrigin ? 'safe-if-true' : null;
  };
  const polarity = conditionPolarity(path.get('test') as AnyPath, leaf);
  if (!polarity) return false;
  return !guard.isTainted(path.get(polarity === 'safe-if-true' ? 'alternate' : 'consequent') as AnyPath);
}

/** 정수 변환·길이처럼 문자열 주입이 불가능한 값 (변수는 초기값·재할당까지 확인) */
export function isNumericSafe(rawPath: AnyPath, depth = 0): boolean {
  if (!rawPath?.node || depth > 4) return false;
  const path = unwrap(rawPath);
  const node = path.node as t.Node;
  switch (node.type) {
    case 'NumericLiteral':
      return true;
    case 'CallExpression':
      return isSanitizerCall(node);
    case 'UnaryExpression':
      return node.operator === '-' || node.operator === '+' || node.operator === '~';
    case 'BinaryExpression':
      return node.operator !== '+'
        ? true // -, *, /, % 등 산술 결과는 숫자
        : isNumericSafe(path.get('left') as AnyPath, depth + 1) &&
            isNumericSafe(path.get('right') as AnyPath, depth + 1);
    case 'LogicalExpression':
      return (
        isNumericSafe(path.get('left') as AnyPath, depth + 1) && isNumericSafe(path.get('right') as AnyPath, depth + 1)
      );
    case 'ConditionalExpression':
      return (
        isNumericSafe(path.get('consequent') as AnyPath, depth + 1) &&
        isNumericSafe(path.get('alternate') as AnyPath, depth + 1)
      );
    case 'Identifier': {
      const binding = path.scope.getBinding(node.name);
      const decl = binding?.path as AnyPath | undefined;
      if (!binding || !decl?.isVariableDeclarator()) return false;
      const init = decl.get('init') as AnyPath;
      if (!init.node || !isNumericSafe(init, depth + 1)) return false;
      return (binding.constantViolations as AnyPath[]).every(
        (v) => v.isAssignmentExpression() && isNumericSafe(v.get('right') as AnyPath, depth + 1),
      );
    }
    default: {
      const chain = memberChain(node);
      return !!chain && chain[chain.length - 1] === 'length';
    }
  }
}
