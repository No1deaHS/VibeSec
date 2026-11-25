# VibeSec (바이브섹)

AI 보조 코딩(Cursor·Copilot 등)으로 만든 코드의 보안 취약점을 점검하고, 안전한 리팩토링 코드를 추천하는 웹 서비스입니다.

**MVP 범위**: 코드 업로드 → 비동기 보안 스캔 → 결과 조회 (end-to-end)

| 기능 | 내용 |
|---|---|
| F1. 코드 업로드 → 보안 스캔 | 폴더/파일 선택 또는 코드 붙여넣기 → `202 Accepted` 즉시 응답 → 워커가 코드 규칙 16종 + 의존성 점검 → AI(Claude) 검증·리팩토링 생성 → 점수 계산 |
| F2. 결과 조회 | 보안 점수·심각도 분포, 취약점 목록·필터, 코드 하이라이팅, 원본↔추천 코드 비교, 채택/오탐 신고 피드백 |

**2차 범위 (구현)**

| 기능 | 내용 |
|---|---|
| zip 업로드 | 브라우저에서 풀어 기존 업로드 형식으로 전송 (서버는 압축을 풀지 않음). 항목 수·총량 제한(압축 폭탄), `../`·절대 경로 항목 제외(zip slip), `.gitignore`·`.env` 처리 동일 |
| SSE 실시간 진행 | 워커가 단계마다 PostgreSQL `NOTIFY` → API 가 `LISTEN` 해 `GET /scans/{id}/events` 로 전달 (AI 검증 진행 n/전체 포함). 끊기면 폴링으로 대체 |
| 추천 재생성·버전 관리 | 이전 추천과 다른 대안을 AI 로 다시 만들기(원하는 수정 방향 입력 가능), 버전별 보기·선택, 채택한 버전 기록. 취약점마다 최대 5개 |
| Refresh Token | httpOnly·SameSite=Strict 쿠키, 쓸 때마다 교체, 재사용 감지 시 그 로그인 전체 폐기. Access Token 은 15분·메모리 보관 |
| 프로젝트 추이 대시보드 | 같은 프로젝트 이름의 스캔을 묶어 점수 추이 그래프·직전 대비 규칙별 변화 |
| 보고서 다운로드 | **HTML**: 점수·OWASP 집계·취약점 상세·추천 코드·체크리스트를 담은 단일 파일 (스크립트 없음, 브라우저 인쇄로 PDF 저장). **SARIF 2.1.0**: GitHub Code Scanning 업로드·VS Code SARIF Viewer 용 — 오탐은 `suppressions`, 유효한 추천 코드는 `fixes` |
| 외부 전송 고지·선택 | 업로드 화면에서 스캔마다 **AI 검증**(코드 조각 → Anthropic)·**의존성 점검**(패키지 이름·버전 → OSV.dev·npm)을 켜고 끈다. 끈 스캔은 어떤 경로(추천 재생성 포함)로도 외부에 보내지 않는다. `/privacy` 데이터 처리 안내 |
| AI 판정 묶기·재사용 | 같은 입력(규칙·코드·주변 문맥)의 후보는 AI 를 한 번만 부르고, 같은 사용자의 이전 스캔 판정을 재사용 (호출 상한 30건을 더 많은 후보에 씀) |
| 추천 코드 재검사 | 추천 코드를 원래 자리에 끼워 넣고 같은 규칙으로 다시 분석 — 파일이 깨지거나 같은 취약점이 남으면 이유를 알려 1회 재요청, 그래도 남으면 채택 불가(INVALID) |
| 바이브 코딩 스택 규칙 | 브라우저 번들에 들어가는 서버 키(`NEXT_PUBLIC_`·`VITE_` 비밀 키, `dangerouslyAllowBrowser`), Supabase RLS 미설정·`using (true)`, Firebase `if true`·테스트 모드 규칙 |
| 의존성 점검 | package.json 직접 의존성의 알려진 취약 버전(OSV.dev), npm 에 없는 패키지(AI 가 지어낸 이름)·갓 올라온 저인기 패키지(슬롭스쿼팅). package-lock.json 은 브라우저에서 설치 버전만 남겨 올림 |
| GitHub PR 스캔·코멘트 | GitHub App 을 설치·연결한 저장소에서 PR 이 열리거나 커밋이 추가되면 Webhook(서명 검증·Delivery ID 중복 제거) → 워커가 설치 토큰으로 **바뀐 파일만** 내려받아 스캔 → 보안 점수·심각도별 개수·주요 취약점·결과 링크를 PR 코멘트로 작성, 다음 커밋부터는 같은 코멘트를 갱신. 결과는 연결한 사용자의 스캔·저장소 이름 프로젝트로 저장 ([docs/GITHUB_APP.md](docs/GITHUB_APP.md)) |

미구현: GitHub OAuth 로그인·push(브랜치) 스캔·줄 단위 리뷰 주석 (아래 향후 과제).

---

## 구조

```
브라우저 ──▶ Next.js (frontend, :3000) ──/api/v1 프록시──▶ Fastify API (backend, :4000)
                                                            │  POST /scans → DB 저장 + 큐 등록 → 202
                                                            ▼
                                     PostgreSQL ◀── 스캔 워커 (BullMQ) ◀── Redis 큐
                                                     AST 분석 → AI 검증 → 점수

GitHub ──Webhook──▶ API: 서명 검증 → webhook_events 기록 → 큐 → 202
                    워커: PR 의 바뀐 파일 내려받기 → 위 스캔 → PR 코멘트 작성·갱신
```

운영 배포에서는 Caddy 가 HTTPS 를 받아 `/api/*`·`/docs` 는 API 로, 나머지 페이지는 Next.js 로 보냅니다 ([docs/DEPLOY.md](docs/DEPLOY.md)).

| 폴더 | 내용 |
|---|---|
| `backend/src/scanner` | 탐지 엔진: Babel AST + 함수 내부 오염 추적(`taint.ts` — Express `req.*`, Fetch API 요청 본문 `await req.json()`·`formData()`·`text()`, Next.js page·layout·route 의 동적 경로 `params`·page 의 `searchParams`·서버 액션(`'use server'`) 인자, `location` 등), 시크릿 패턴(`secrets.ts`), Supabase·Firebase·공개 환경 변수(`baas.ts`), 규칙 카탈로그(`rules.ts`) |
| `backend/src/pipeline` | 큐(BullMQ), 워커 처리(`process-scan.ts`), AI 검증·응답 파싱(`ai-verifier.ts`), 추천 코드 재검사(`suggestion-check.ts`), 의존성 점검(`dependencies.ts`), 점수 |
| `backend/src/routes` | REST API: MVP 15개 + 2차 범위 8개 + GitHub 연동 6개 (+ `/health`) |
| `backend/src/github` | GitHub App: API 클라이언트(App JWT·설치 토큰, `client.ts`), Webhook 서명 검증·이벤트 해석(`webhook.ts`), PR 파일 내려받기·스캔·코멘트(`pr-scan.ts`, `comment.ts`) |
| `backend/src/report` | 보고서 생성: HTML(`html.ts`)·SARIF(`sarif.ts`) |
| `backend/src/benchmark` | 탐지 정확도 벤치마크 (코드 규칙 16종 × 취약·안전 사례 + HTML·DOM XSS·외부 검증 유형 등 추가 사례 = 276건) |
| `backend/scripts` | 벤치마크 표, 외부 검증, self-scan, 성능 측정(`perf/`, [성능](#성능)) |
| `frontend/src` | Next.js App Router 화면 |

### 기술 스택
Node.js 24 · TypeScript · Fastify 5 · PostgreSQL 16 · Redis 7 + BullMQ 6 · Babel 8 · Claude API(`claude-opus-5-5`) · Next.js 16 · Tailwind CSS 4 · Vitest · Biome

---

## 실행 방법

준비물: Node.js 22 이상, Docker

```bash
# 1) 환경 변수 — 키 이름만 있는 예시를 복사해 값을 채운다 (.env 는 커밋 금지)
cp .env.example .env
#    POSTGRES_PASSWORD, REDIS_PASSWORD, JWT_SECRET(32자 이상)을 채우고
#    DATABASE_URL·TEST_DATABASE_URL·REDIS_URL 에 같은 비밀번호를 넣는다.
#    ANTHROPIC_API_KEY 는 선택 (없으면 AI 검증 없이 AST 결과만 저장)

# 2) PostgreSQL + Redis
docker compose up -d

# 3) 백엔드 (API 서버와 워커를 각각 실행, 시작 시 마이그레이션 자동 적용)
cd backend && npm install
npm run dev          # API  http://localhost:4000  (Swagger UI: /docs)
npm run dev:worker   # 스캔 워커

# 4) 프런트엔드
cd frontend && npm install
npm run dev          # http://localhost:3000  (/api/v1 → BACKEND_URL 로 프록시)
```

프로덕션: `npm run build` 후 `npm start` / `npm run start:worker`. 프런트엔드의 `/api/v1` 프록시 주소는 **빌드 시점**의 `BACKEND_URL` 로, canonical·`sitemap.xml`·`robots.txt` 에 쓰는 공개 주소는 **빌드 시점**의 `NEXT_PUBLIC_SITE_URL` 로 정해집니다.

**운영 배포 (가상 서버 한 대)**: `docker-compose.prod.yml` 로 Caddy(HTTPS 자동 발급)·web·api·worker·PostgreSQL·Redis 를 함께 띄웁니다. 외부에는 Caddy 의 80·443 만 열립니다. 서버 준비부터 첫 배포·업데이트·롤백·백업 복구·점검 목록까지 [docs/DEPLOY.md](docs/DEPLOY.md) 의 명령을 순서대로 실행하면 됩니다 (PC 의 Docker Desktop 으로 `https://localhost` 에서 같은 구성을 미리 확인하는 방법 포함). GitHub App 만들기·서버 설정·PR 코멘트 점검은 [docs/GITHUB_APP.md](docs/GITHUB_APP.md) (GitHub App 값 네 개를 비워 두면 GitHub 연동만 꺼집니다).

보안 가이드(`/rules`)는 백엔드 규칙에서 생성한 `frontend/src/generated/rules.json` 으로 빌드 때 HTML 을 만듭니다. 규칙을 바꾸면 `cd backend && npm run export:rules` 로 다시 생성하세요 (최신이 아니면 백엔드 테스트가 실패합니다).

---

## API (15개, 기본 경로 `/api/v1`)

Swagger(OpenAPI 3) 문서: `http://localhost:4000/docs`

| # | Method | Path | 기능 | 인증 |
|---|---|---|---|---|
| 1 | POST | `/auth/signup` | 회원가입 | - |
| 2 | POST | `/auth/login` | 로그인 (Access Token 발급) | - |
| 3 | GET | `/users/me` | 내 정보 | JWT |
| 4 | POST | `/scans` | 코드 업로드 + 스캔 요청 → **202** + `Location` | JWT |
| 5 | GET | `/scans` | 내 스캔 목록 (page, size, status) | JWT |
| 6 | GET | `/scans/{scanId}` | 상태·요약 (폴링 대상) | JWT |
| 7 | DELETE | `/scans/{scanId}` | 스캔·업로드 원문 삭제 | JWT |
| 8 | GET | `/scans/{scanId}/files` | 파일 목록·파일별 취약점 수 | JWT |
| 9 | GET | `/scans/{scanId}/files/{fileId}` | 하이라이팅용 원문 + 취약 구간 | JWT |
| 10 | GET | `/scans/{scanId}/vulnerabilities` | 취약점 목록 (severity, owasp, path, status, includeRejected) | JWT |
| 11 | GET | `/vulnerabilities/{vulnId}` | 상세 (규칙·위치·AI 판정·추천 코드) | JWT |
| 12 | PATCH | `/vulnerabilities/{vulnId}` | 피드백: `status`(오탐 신고), `adoption`(채택 여부) | JWT |
| 13 | GET | `/rules` | 탐지 규칙 목록 (OWASP·CWE) | - |
| 14 | GET | `/rules/{ruleCode}` | 개선 가이드 (Markdown) | - |
| 15 | GET | `/metrics` | 탐지 정확도·채택률·오탐 신고율·스캔 완료율 | JWT |

**2차 범위 API (8개)**

| Method | Path | 기능 | 인증 |
|---|---|---|---|
| POST | `/auth/refresh` | Refresh Token 쿠키로 Access Token 갱신 (토큰 교체·재사용 감지) | 쿠키 |
| POST | `/auth/logout` | 이 로그인의 Refresh Token 폐기·쿠키 삭제 → **204** | 쿠키 |
| GET | `/scans/{scanId}/events` | 진행 상황 SSE (`text/event-stream`, fetch 스트리밍으로 구독) | JWT |
| GET | `/vulnerabilities/{vulnId}/suggestions` | 추천 버전 목록 (재생성 진행 폴링 대상) | JWT |
| POST | `/vulnerabilities/{vulnId}/suggestions` | 추천 다시 만들기 (`hint` 선택) → **202** + `Location` | JWT |
| GET | `/projects` | 프로젝트 목록 (최근 점수·변화·미니 추이) | JWT |
| GET | `/projects/{projectId}` | 점수 추이·직전 대비 규칙별 변화 | JWT |
| GET | `/scans/{scanId}/report` | 보고서 첨부 파일 (`format=html`(기본)·`sarif`). 완료 전이면 **409** | JWT |

**GitHub 연동 API (6개)** — 서버에 GitHub App 이 설정되지 않으면 404 (목록 조회만 `enabled: false`)

| Method | Path | 기능 | 인증 |
|---|---|---|---|
| POST | `/webhooks/github` | GitHub Webhook 수신. 서명이 틀리면 **401**, 처리할 이벤트는 큐에 넣고 **202**, 이미 받은 Delivery ID 는 **200**(DUPLICATE) | 서명 |
| POST | `/github/link-state` | 15분짜리 일회용 state 를 붙인 App 설치 링크 발급 → **201** | JWT |
| POST | `/github/installations` | Setup URL 로 돌아온 `installationId`·`state` 로 설치를 내 계정에 연결 (state 검증·GitHub 에서 설치 확인) → **201**. 다른 계정에 연결된 설치·연결 버튼 전에 있던 설치는 **409** | JWT |
| GET | `/github/installations` | 연결한 설치와 저장소 목록 (GitHub 에서 바로 조회) | JWT |
| PATCH | `/github/installations/{installationId}` | 설치별 PR 스캔의 `aiAnalysis`·`dependencyCheck` | JWT |
| DELETE | `/github/installations/{installationId}` | 연결 해제 → **204** (지난 스캔 결과는 남음) | JWT |

기존 API 확장: `POST /scans` 에 `projectName`(같은 이름이면 같은 프로젝트)·`aiAnalysis`·`dependencyCheck`(외부 전송 선택, 기본 true), `GET /scans` 에 `projectId` 필터, 스캔 응답에 `aiEnabled`·`dependencyCheck`, `PATCH /vulnerabilities/{vulnId}` 에 `suggestionVersion`(보여 줄 추천 버전). AI 검증을 끈 스캔의 추천 재생성은 **409**.

**공통 규칙**
- 경로는 복수 명사, 상태 변경은 `PATCH`, JSON 필드는 camelCase, 시간은 ISO-8601(UTC)
- 성공 `{ "data": … }` / 목록 `{ "data": [ … ], "meta": { "page", "size", "total" } }`
- 실패 `{ "error": { "code", "message" } }` — `VALIDATION_ERROR` 400 · `UNAUTHORIZED` 401 · `NOT_FOUND` 404 · `CONFLICT` 409 · `PAYLOAD_TOO_LARGE` 413 · `RATE_LIMITED` 429 · `INTERNAL_ERROR` 500 · `UPSTREAM_ERROR` 502 (GitHub 등 외부 서비스 오류)
- 비동기: 오래 걸리는 작업은 `202` + `Location` + `{ "data": { "id", "status": "QUEUED" } }` → `GET` 폴링. 상태는 `QUEUED → RUNNING → COMPLETED | FAILED`
- 다른 사용자의 리소스는 존재 여부를 숨기기 위해 404 로 응답

---

## 데이터 모델 (4개 테이블)

| 테이블 | 존재 이유 |
|---|---|
| `users` | 스캔 소유권(내 결과만 조회), 채택률 집계 주체 |
| `scans` | 비동기 작업 단위 — 상태·단계·점수·심각도별 개수·처리 시간 |
| `scan_files` | 워커 입력 + 하이라이팅 원문 + 파일별 분석/스킵 사유. 분석이 끝나면 원문의 비밀번호·키 값은 가려서 보관하고, 원문은 `SOURCE_RETENTION_DAYS`(기본 7일) 후 자동 삭제 |
| `vulnerabilities` | 탐지 결과 + AI 판정 + 추천 코드 + 사용자 피드백(오탐 신고·채택) |

2차 범위에서 추가한 테이블:

| 테이블 | 존재 이유 |
|---|---|
| `suggestions` | 추천 코드 버전 이력 (1번 = 스캔 때 추천). `vulnerabilities.suggestion_version`·`adopted_version` 이 지금 보여 주는 버전·채택한 버전을 가리킴 |
| `refresh_tokens` | Refresh Token 해시(원문 미저장)·로그인 묶음(family)·교체·폐기 기록. 만료 하루 뒤 정리 |
| `projects` | 같은 코드베이스의 스캔 묶음 (`scans.project_id`). 이름은 사용자별로 대소문자 무시 고유 |

GitHub 연동에서 추가한 테이블 (`008_github_app.sql`):

| 테이블 | 존재 이유 |
|---|---|
| `webhook_events` | Webhook 수신 기록 — Delivery ID(기본 키)로 같은 전달을 한 번만 처리. 워커가 쓰는 필드만 저장(원문 전체 아님), 처리 결과(PROCESSED·IGNORED·FAILED)와 사유. 30일 뒤 정리 |
| `github_installations` | VibeSec 사용자에 연결한 App 설치 (설치 하나 = 사용자 한 명), 설치별 AI 검증·의존성 점검 선택 |
| `github_link_states` | 설치 연결 요청의 일회용 state (SHA-256 해시만, 15분) |
| `github_pull_requests` | PR 별 마지막 커밋과 우리 코멘트 ID — 늦게 끝난 이전 커밋 결과가 코멘트를 덮어쓰지 않게, 코멘트를 하나로 유지 |
| `github_pull_scans` | PR 스캔의 출처 (설치·저장소·PR·커밋) |

추가 컬럼: `scans.ai_enabled`·`scans.dependency_check`(외부 전송 선택), `vulnerabilities.ai_input_hash`(AI 판정 재사용 키 — 코드 원문이 아닌 SHA-256, 같은 사용자 안에서만 재사용).

탐지 규칙은 런타임에 바뀌지 않으므로 테이블 대신 코드 상수(`backend/src/scanner/rules.ts`)로 관리합니다. 스키마: `backend/migrations/001_init.sql` ~ `008_github_app.sql` (서버·워커 시작 시 자동 적용)

---

## 탐지 규칙 (코드 16종 + 의존성 2종, OWASP Top 10 2021)

| 코드 | 취약점 | OWASP | CWE | 기본 심각도 |
|---|---|---|---|---|
| VS-SQLI | SQL Injection | A03 | CWE-89 | CRITICAL |
| VS-NOSQL | NoSQL Injection (MongoDB 연산자 주입·`$where`) | A03 | CWE-943 | HIGH |
| VS-CMDI | OS Command Injection | A03 | CWE-78 | CRITICAL |
| VS-XSS | Cross-Site Scripting | A03 | CWE-79 | HIGH |
| VS-SECRET | 하드코딩된 API Key·비밀번호 | A07 | CWE-798 | CRITICAL |
| VS-PATH | Path Traversal | A01 | CWE-22 | HIGH |
| VS-SSRF | Server-Side Request Forgery | A10 | CWE-918 | HIGH |
| VS-CRYPTO | 취약한 해시·암호 | A02 | CWE-327 | MEDIUM |
| VS-DESER | 안전하지 않은 역직렬화 | A08 | CWE-502 | HIGH |
| VS-CORS | 모든 출처 허용 CORS | A05 | CWE-942 | MEDIUM |
| VS-JWT | JWT 서명 미검증·none 허용 | A07 | CWE-347 | HIGH |
| VS-REDIRECT | Open Redirect | A01 | CWE-601 | MEDIUM |
| VS-EVAL | eval 등 동적 코드 실행 | A03 | CWE-95 | HIGH |
| VS-XXE | XML External Entity (libxmljs `noent`·`dtdload`) | A05 | CWE-611 | HIGH |
| VS-CLIENT-SECRET | 브라우저에 노출되는 서버 전용 키 (`NEXT_PUBLIC_`·`VITE_`·`REACT_APP_`·`EXPO_PUBLIC_` 비밀 키, AI SDK `dangerouslyAllowBrowser`) | A01 | CWE-200 | CRITICAL |
| VS-OPEN-ACCESS | DB 접근 규칙 미설정 (Supabase RLS 미설정·해제·`using (true)` 정책, Firebase `if true`·테스트 모드·`{document=**}` 에 로그인만 검사) | A01 | CWE-862 | CRITICAL |
| VS-VULN-DEP | 알려진 취약점이 있는 의존성 (OSV.dev 조회) | A06 | CWE-1395 | 취약점 심각도 |
| VS-UNKNOWN-PKG | npm 에 없는 패키지·갓 올라온 저인기 패키지 (AI 가 지어낸 이름, 슬롭스쿼팅) | A08 | CWE-829 | HIGH |

의존성 규칙 2종은 외부 데이터로 판정하므로 오프라인 벤치마크와 AI 검증 대상에서 빠집니다. `package.json` 의 직접 의존성만 보며(하위 의존성은 `npm audit`), 버전은 같은 폴더 `package-lock.json` 의 설치 버전, 없으면 범위의 최소 버전 기준입니다. 외부 조회가 실패하면 그 부분만 건너뜁니다. Supabase RLS 는 같은 스캔의 다른 마이그레이션 파일에서 켠 테이블도 반영하고, `supabase/` 경로이거나 RLS·`auth.uid()` 를 쓰는 SQL 에서만 "RLS 미설정"을 봅니다(MySQL 스키마 등 제외).

분석 대상: JS/TS(`.js .jsx .mjs .cjs .ts .tsx`)와 HTML·서버 템플릿(`.html .htm .ejs .hbs .pug .njk` 의 `<script>`·이벤트 속성·`javascript:` URL, 템플릿 원문 출력 `<%- %>`·`{{{ }}}`·`!{}`·`!=`·`| safe`)은 AST 분석, Supabase 마이그레이션(`.sql`)·Firebase 규칙(`firestore.rules`·`storage.rules`·`database.rules.json`)은 접근 규칙, 설정 파일(`.env .json .yml .py …`)은 하드코딩 시크릿과 공개 접두사가 붙은 비밀 키 이름을 검사합니다. 테스트 코드(`test/`, `*.spec.ts` 등)와 번역 파일(`i18n/`, `locales/` 등)은 예시 계정·화면 문구가 많아 `password = '…'` 같은 이름 기반 시크릿은 건너뛰고, 실제 키 형식(GitHub·AWS·Stripe 토큰, PEM 개인 키 등)만 탐지합니다. `session({ secret })`·`cookieParser()`·`jwt.sign/verify`·`createHmac` 의 키 자리에 넣은 고정 문자열은 `'keyboard cat'` 같은 예제 값이어도 시크릿으로 봅니다.

> HTML 은 인라인 `<script>` 블록, `onclick="…"` 같은 이벤트 속성, `href="javascript:…"` URL 의 코드를 JavaScript 로 분석하고, 줄·열은 원본 HTML 기준으로 표시합니다(`&quot;` 같은 문자 참조를 풀어도 위치 유지). `src=` 로 불러오는 외부 스크립트는 그 파일을 함께 올리면 따로 분석됩니다. JS 에서 `a.href`·`setAttribute('href' | 'onclick' | 'srcdoc', …)` 에 사용자 입력을 넣어 `javascript:` URL 이 될 수 있는 경우도 VS-XSS 로 탐지합니다. `<script>` 안의 서버 템플릿 태그(`<%= %>`·`{{ }}`·`{% %}`)는 같은 길이의 식별자로 바꿔 구문 분석합니다. 템플릿 원문 출력 중 `include`·레이아웃 본문(`<%- body %>`·`{{{body}}}`)은 제외합니다. Vue·Angular 템플릿 문법(`@click`, `(click)`, `v-html`)과 Pug 의 `script.` 블록은 분석하지 않습니다. 512KB 를 넘는 파일은 번들·외부 라이브러리로 보고 분석하지 않습니다.

**2단계 판정**: AST 규칙이 후보를 넓게 찾고 → AI 가 실제 취약 여부(`CONFIRMED`/`REJECTED`)와 수정 코드를 JSON 으로 돌려줍니다. 응답은 스키마(zod)·구문 분석(Babel)·**재검사**(추천 코드를 원문에 넣고 같은 규칙으로 다시 분석)로 검증하고, 실패하면 이유를 알려 1회 재요청, 그래도 형식이 틀리면 AST 결과만 저장(`UNVERIFIED`)합니다. AI 에는 시크릿을 마스킹한 후보 구간과 주변 문맥만 보냅니다. 입력이 같은 후보는 한 번만 보내고, 같은 사용자·같은 모델·같은 프롬프트 버전의 이전 판정이 있으면 재사용합니다.

**보안 점수** = 100 − (Critical×10 + High×5 + Medium×2 + Low×0.5), 최저 0. AI 오탐 판정과 사용자 오탐 신고는 제외합니다.

### 탐지 한계

- **함수 하나 안에서만 추적합니다.** 사용자 입력을 다른 함수에 인자로 넘기고 그 함수 안에서 위험하게 쓰면 놓칩니다. 예: 서버 액션이 export 하지 않은 도우미 함수 `notify(String(formData.get('url')))` 로 값을 넘기고 도우미가 `fetch(url)` 하는 경우. 함수 사이 추적이 필요해 다음 단계 과제로 둡니다.
- **검증은 사용 지점과 같은 함수의 if 문·조건식만 인정합니다.** 다른 함수에서 미리 검사한 값은 검증되지 않은 것으로 보아 정적 단계에서 탐지되고, AI 검증이 거릅니다.
- **이름으로 판단하는 검사 함수(`isAllowedHost`·`isDisallowedHost`)는 같은 파일에 정의한 것만 믿습니다.** 다른 모듈에서 가져온 함수는 구현을 볼 수 없어(허용 목록이라면서 부분 문자열만 보는 구현이 흔함 — Juice Shop 의 `isRedirectAllowed`) 이름이 allow 로 시작해도 검증으로 보지 않습니다. 그래서 올바른 공용 검사 함수를 가져다 쓴 코드도 정적 단계에서는 탐지됩니다. 같은 파일의 함수도 이름만 보고 구현까지 확인하지는 않습니다.

---

## 성과 지표

| 지표 | 정의 | 측정 |
|---|---|---|
| **탐지 정확도** | 라벨된 벤치마크의 Recall = TP/(TP+FN), Precision = TP/(TP+FP) | `npm run benchmark` (CI 게이트: 10종 이상, 둘 다 80% 이상) |
| **채택률** | 채택(ACCEPTED) ÷ 유효 추천(VALID)이 제공된 취약점 수 | 상세 화면 "추천 코드 채택" → `PATCH` 기록 → `GET /metrics` |

보조 지표: 오탐 신고율(실사용 정확도), 스캔 완료율(운영 지표).

현재 벤치마크 결과: 코드 규칙 16종 · 276건 · Precision 100% · Recall 100% (의존성 규칙 2종은 외부 데이터라 제외, 가짜 OSV·npm 응답으로 단위·통합 테스트).
> ⚠ 벤치마크 샘플은 탐지 규칙과 같은 작성자가 만들었으므로 내부 측정치입니다. 그래서 아래 외부 검증을 함께 봅니다.

### 외부 검증 (공개 취약 프로젝트)

`npm run validate:external` — OWASP Juice Shop·NodeGoat·DVNA 를 고정 커밋으로 내려받아(`.cache/external`, 코드는 실행하지 않음) 서비스 업로드와 같은 기준(512KB 이하 파일)으로 정적 분석 단계를 측정합니다 (`--ai` 를 붙이면 AI 판정 후 수치도 함께, 아래 참고).

- **Recall 정답**: 각 프로젝트가 스스로 밝힌 취약점 (Juice Shop 의 `vuln-code-snippet` 표시·챌린지 목록, NodeGoat 튜토리얼, DVNA `docs/solution`). 측정 시점별로 묶어 따로 셉니다: 처음 정답 17건 → VS-NOSQL 추가분 4건 → DVNA 추가분 10건 → VS-XXE 추가분 1건. 출처는 `scripts/external/labels.ts` 에 함께 기록
- **Precision**: 모든 탐지를 TP/FP 로 판정한 기록 기준. 새 탐지는 "판정 대기"로 표시되어 확인 후 기록에 추가

| 시점 | Recall | Precision (시크릿 외) | Precision (시크릿) | Precision (전체) |
|---|---|---|---|---|
| 1차 측정 | 11/17 = 64.7% | 66.7% | 14.6% | 21.3% |
| 1차 개선 | 16/17 = 94.1% | 70.9% | 100% | 81.2% |
| 2차 개선 | 17/17, NoSQL 포함 21/21 | 82.8% | 100% | 88.3% |
| DVNA 추가 직후 (개선 전) | 26/31 = 83.9% (DVNA 5/10) | 84.1% | 100% | 88.9% |
| 3차 개선 | 31/31 (DVNA 10/10) | 86.3% | 100% | 90.3% |
| 4차 개선 (정답 정정 전) | 32/32 = 100% (XXE 포함) | 88.6% | 100% | 92.0% |
| 정답 정정 (현재, 정적 단계) | **32/32 = 100%** | **81.0%** (64/79) | **97.0%** (32/33) | **85.7%** (96/112) |
| 현재 + AI 판정 (Opus 5.5) | **32/32 = 100%** | **100%** (62/62) | **100%** (19/19) | **100%** (81/81) |

1차 개선: 테스트·번역 파일의 이름 기반 시크릿 제외, 요청 객체 구조 분해(`({ query }: Request, res)`) 추적, Angular `bypassSecurityTrust*`, 알고리즘을 고정하지 않은 JWT 검증(express-jwt·jws·공개 키), 템플릿 `autoescape: false`.
2차 개선: VS-NOSQL 규칙 추가(요청 본문·쿼리 값을 그대로 넣은 MongoDB 조건, `$where` 문자열 결합), vm 샌드박스 안의 eval 계열 함수·`notevil`·`safe-eval` 실행 탐지, if 문 검증 인식(`if (!file.includes('/'))`·정규화 경로의 `startsWith` 조기 반환·`typeof x === 'string'`), 배열 리터럴 허용 목록 조건식(`['jpg', 'png'].includes(ext) ? ext : 'jpg'`).
3차 개선: `.ejs` 템플릿 분석(`<%- %>` 원문 출력, `<script>` 안 템플릿 태그 처리), 서명·암호 키 자리의 고정 문자열(`session({ secret: 'keyboard cat' })`·`cookieParser('…')`·`createHmac(…, '…')`), `mathjs.eval`(v6 이전 API, 구버전 수식 RCE).
4차 개선: VS-XXE 규칙 추가(libxmljs `noent`·`dtdload`), Handlebars `{{{ }}}`·Pug `!{}`/`!=`·Nunjucks·swig `| safe` 원문 출력, 숫자·고정 상수로만 만든 eval 식 제외(캡차 계산식), 측정에도 서비스와 같은 512KB 기준 적용(번들된 three.js 제외).
정답 정정 (2026-11-25): AI 판정 단계 측정에서 REJECTED 된 TP 를 코드와 다시 대조해 보니, TP 로 기록한 7건이 실제로는 정적 오탐이었습니다. 탐지 결과는 그대로이고 판정 기록(`scripts/external/labels.ts`)만 TP → FP 로 고쳤으므로, 정적 단계 Precision 이 92.0% → 85.7% 로 내려갔습니다 (TP 103 → 96, FP 9 → 16). Recall 은 그대로입니다.

| 정정한 탐지 | 건수 | 처음 기록 | 다시 확인한 내용 |
|---|---|---|---|
| Juice Shop `routes/vulnCodeFixes.ts`·`vulnCodeSnippet.ts` VS-PATH | 4 | `req.body.key` 로 `../` 경로 조작 가능 | `readFixes` 는 codefixes 폴더의 실제 파일명 중 `${key}_` 로 시작하는 것만, `retrieveCodeSnippet` 은 등록된 챌린지 키만 돌려주고 없으면 404. 파일명·키에 `/` 가 없어 `../` 는 싱크에 닿지 못함 |
| Juice Shop `codefixes/iacLeakedKeyChallenge_1.tf:170` VS-SECRET | 1 | 개인 키 하드코딩 (키가 든 다른 .tf 와 정규식 하나로 묶여 있었음) | `private_key = var.tls_private_key` — 리터럴이 아니라 변수 참조 |
| DVNA `adminusers.ejs:40`·`products.ejs:49` VS-XSS | 2 | 바로 아래 줄의 정답(41·50행)이 ±3줄 창에 걸려 TP 로 셈 | 출력하는 값이 DB 자동 증가 정수 id 라 스크립트를 넣을 수 없음. 판정 기록에 줄 단위 항목(`line`)을 추가해 창보다 먼저 보게 함 |

정정 후 정적 오탐 16건은 문맥 판단이 필요한 유형 9건(서버가 만든 SVG, 챌린지 판정용 jwt.decode, 체크섬용 MD5, 빌드 스크립트, 테스트 코드 등)과 위 7건입니다. 정적 단계 수치라 실제 스캔에서는 AI 검증이 한 번 더 거르며, AI 판정에서 16건 모두 걸러졌습니다 (아래).

#### AI 판정까지 포함한 측정 (`--ai`)

`npm run validate:external -- --ai` — 위 정적 탐지를 서비스 워커와 같은 방식(시크릿을 가린 취약 구간·주변 문맥, 입력이 같은 탐지는 한 번만, 추천 코드 재검사, 심각도·신뢰도 순 상한, 동시 3개)으로 실제 AI 검증기(`src/pipeline/ai-verifier.ts`)에 보내고, 같은 정답 기준(`scripts/external/labels.ts`)으로 AI 가 REJECTED 로 판정한 탐지를 뺀 Precision·Recall 을 정적 단계 수치와 나란히 출력합니다. 판정 실패(UNVERIFIED)·상한 밖 탐지는 서비스에서처럼 탐지로 남깁니다. 정적 오탐이 하나하나 걸러졌는지, AI 가 걸러 낸 실제 취약점(TP)이 있는지도 건별로 보여 줍니다.

- `ANTHROPIC_API_KEY` 필요 (환경 변수 또는 루트 `.env`, 모델은 `AI_MODEL`). 없으면 예상 호출 수·토큰·비용만 안내하고 종료 코드 1
- `--max-ai-calls <n>`: 검증 묶음 호출 상한 (기본 150, 묶음당 재요청 포함 최대 2회 요청) · `--dry-run`: 부르지 않고 계획·예상 비용만 · `--ai-fresh`: 저장된 판정 무시
- 받은 판정은 `.cache/external/ai-verdicts.json` 에 모델별로 저장해, 다시 실행하면 판정을 받지 못한 묶음(UNVERIFIED)만 다시 부릅니다 (실제 사용 토큰·비용도 출력)

**측정 결과 (2026-11-25, claude-opus-5-5 · effort medium)**: 탐지 112건 → 검증 묶음 109개, CONFIRMED 81건 · REJECTED 31건 · UNVERIFIED 0건. 위 표의 마지막 행이며, 정답 정정 전후 모두 같은 수치입니다 (정정한 7건은 AI 가 REJECTED 로 판정한 탐지).

- **정적 오탐 16건은 모두 REJECTED** 로 걸러졌습니다 (정정 전 기준으로도 9건 모두).
- **알려진 취약점 32건은 모두 남아 Recall 은 떨어지지 않았습니다.** 다만 TP 로 기록한 탐지 96건 중 15건이 REJECTED 되어 TP 탐지는 81건(84.4%)이 남았습니다 (정정 전 기준 103건 중 22건, 78.6%). 15건을 코드와 대조한 결과:

| 분류 | 건수 | 내용 | 판단 |
|---|---|---|---|
| 지금 코드로는 악용 불가 | 2 | 항상 참인 조건 뒤라 실행되지 않는 SQL 결합 (`unionSqlInjectionChallenge_3`) · 작성자 조건 때문에 자기 리뷰만 바뀌는 NoSQL 연산자 주입 (`forgedReviewChallenge_2_correct`) | 기준 차이. AI 설명에 근본 수정(바인드 파라미터·타입 검사) 권고는 남음 |
| 데모·시드·테스트 자격 증명 | 13 | Juice Shop `users.yml` 시드 비밀번호 5건 · `login.ts` 챌린지 정답 비교값 5건 · NodeGoat `db-reset.js` 시드 2건 · 테스트용 ZAP API 키 1건 | 기준 차이. AI 가 "교육용 앱의 공개 데모 데이터"라는 프로젝트 맥락으로 판단 (아래 향후 과제) |

- **실제 비용**: 시험 실행 10묶음 + 나머지 101묶음 = 요청 139회 (재요청 약 25%), 입력 214,845 · 출력 95,005 토큰, **약 $2.76**, 약 6분 30초. 요청당 평균 입력 약 1,550 · 출력 약 680 토큰
- **예상 비용** (`--dry-run`, 위 실측으로 보정, 109묶음 기준): Opus 5.5 약 $2.3~3.6 · Sonnet 5.5 약 $1.2~1.8 (Sonnet 은 thinking 양이 달라 실측과 차이가 날 수 있음)

### 향후 과제

- **Terraform·HCL 변수 참조를 시크릿으로 잡는 정적 오탐**: `private_key = var.tls_private_key` 처럼 값이 리터럴이 아닌 변수 참조(`var.`·`local.`·`module.` 등)도 VS-SECRET 으로 탐지합니다 (외부 검증 `iacLeakedKeyChallenge_1.tf:170`). 리터럴 값만 시크릿으로 보도록 고치고 벤치마크에 안전 사례를 추가할 예정입니다.
- **AI 의 시크릿 판정을 보수적으로**: 외부 검증에서 데모·시드 자격 증명 13건이 "교육용 앱의 공개 데모 데이터"라는 이유로 REJECTED 되었습니다. 일반 서비스 코드에서도 같은 이유로 걸러질 수 있으므로, 실제 키 형식(GitHub·AWS·Stripe 토큰, PEM 개인 키 등)과 일반 서비스 코드의 하드코딩 비밀번호는 "데모·예시"라는 이유만으로 REJECTED 하지 못하게 할 예정입니다 (프롬프트 지침 또는 판정 후 규칙). 테스트 파일·명확한 플레이스홀더(`changeme`·`xxx` 등)는 지금처럼 거릅니다. 일반 서비스 코드처럼 보이는 seed 비밀번호 사례로 바꾸기 전후 판정을 비교합니다 (실제 API 호출 필요).
- **배포 자동화(CI/CD)**: 지금은 서버에서 `git pull` → `docker compose up -d --build` 를 직접 실행합니다 ([docs/DEPLOY.md](docs/DEPLOY.md)). 다음 단계로 GitHub Actions 에서 이미지를 빌드해 레지스트리에 올리고 서버가 받아 교체하게 할 예정입니다. 그러면 서버에서 빌드하지 않아 메모리 부담도 없어집니다.
- **GitHub 연동 다음 단계**: PR 스캔·요약 코멘트까지 구현했습니다 ([docs/GITHUB_APP.md](docs/GITHUB_APP.md)). 이어서 GitHub OAuth 로그인(지금은 이메일 가입만), push(브랜치) 이벤트 스캔(지금은 PR 만), Check Runs·코드 줄 단위 리뷰 주석(지금은 PR 당 요약 코멘트 하나), SARIF 를 GitHub Code Scanning 에 자동 업로드(지금은 보고서로 SARIF 를 내려받아 직접 올림)를 할 예정입니다.
- **설치 연결 확인 강화**: Setup URL 의 `installation_id` 는 위조할 수 있어 지금은 일회용 state·GitHub 에서 설치 확인·"연결 버튼을 누른 뒤 설치된 것만"·"먼저 연결한 계정만"으로 막습니다. GitHub 가 권하는 방법(설치한 사람의 user access token 으로 그 설치에 접근할 수 있는지 확인)은 OAuth 가 필요해 OAuth 로그인과 함께 넣을 예정입니다. 그러면 조직 소유자가 나중에 승인한 설치도 연결할 수 있습니다.
- **PR 스캔의 전체 맥락**: 바뀐 파일만 내려받으므로 바뀌지 않은 파일에 있는 설정(예: 다른 마이그레이션에서 켠 RLS)을 함께 보지 못합니다. 필요한 관련 파일만 더 내려받는 방식을 성능과 함께 검토합니다. 탐지 규칙 자체의 변경은 이번 연동에 포함하지 않았습니다.
- **운영 모니터링**: 지금은 `docker compose logs`·헬스체크·재시작 정책뿐입니다. 오류 알림·지표 수집(업타임 확인, 로그 모으기) 도구를 붙일 예정입니다.
- **성능·확장**: 서버 한 대 구성입니다. 사용량이 늘면 워커 수 조정·성능 최적화와 함께 여러 대(쿠버네티스 등)로 나누는 것을 검토합니다.
- **백업 외부 보관**: 백업이 서버 디스크(`/var/backups/vibesec`)에만 남으므로 오브젝트 스토리지 등 다른 곳으로 자동 복사합니다.
- **성능 다음 단계**: 12주차 측정에서 개선이 필요한 API 가 없어([성능](#성능)) 다음은 하지 않았습니다.
  - 캐시(Redis 등) 도입과 서버 사양 변경: 조회 API 의 p95 가 15ms 안팎이라 지금은 필요 없습니다.
  - 프런트엔드 성능과 운영 서버(Lightsail 2vCPU) 측정: 이번에는 로컬 PC 에서 백엔드만 쟀습니다.
  - `GET /metrics`: 요청할 때마다 그 사용자의 취약점 전체를 집계합니다(2만 건에 약 13ms, 순차 스캔). 사용자당 취약점이 수십만 건 규모가 되면 다시 측정하고 집계 테이블이나 캐시를 검토합니다.
  - 스캔 처리: 파일 300개에 약 2.5초가 걸리고, 그중 AST 분석은 약 0.5초입니다(분석만 따로 잼). 나머지는 주로 파일 상태와 취약점을 한 행씩 쓰는 DB 쿼리로 보입니다. 처리 시간이 문제가 되면 한 번에 묶어 쓰도록(`unnest`) 바꿉니다.

---

## 성능

`npm run perf`(backend)는 PostgreSQL·Redis 컨테이너가 떠 있어야 합니다.
- **하는 일**: 테스트 DB(이름이 `_test`로 끝나는 DB만)를 비우고 고정 시드 데이터를 넣은 뒤, 조회 API의 p50·p95와 업로드 스캔 처리 시간을 Markdown 표로 출력합니다.
- **넣는 데이터**: 사용자 1, 프로젝트 5, 스캔 200, 파일 7,097, 취약점 20,000
- **같은 표가 나오는 이유**: 데이터, 요청 순서, 횟수가 고정입니다. 다시 돌려도 행 수와 응답 크기는 똑같고, 시간만 실행마다 ±10% 안팎에서 달라집니다.
- **조회 API 재는 법**: 실제 HTTP(127.0.0.1)로 요청을 하나씩 보냅니다. 예열 20회 뒤 200회를 잽니다. 취약점 목록은 취약점이 가장 많은 스캔(899건)으로 잽니다.
- **스캔 처리 시간 재는 법**: 벤치마크 사례로 만든 파일 10·100·300개(JS/TS는 파일당 약 3KB)를 올립니다. AI와 의존성 점검은 끕니다. 크기마다 3회 돌려 중앙값을 냅니다.
- **고치는 기준**: p95가 500ms를 넘는 API만 고칩니다. 원인은 EXPLAIN ANALYZE로 확인하고, 인덱스는 새 마이그레이션으로 추가합니다.

### 12주차 측정 결과: 개선 불필요

2026-11-25에 로컬 PC(Ryzen 7 9700X, Node 24, PostgreSQL 16 Docker)에서 쟀습니다. 모든 조회 API의 p95가 15ms 이내여서 인덱스와 쿼리는 바꾸지 않았습니다. 같은 조건으로 두 번 돌린 값입니다.

| API | 조건 | 응답 행 / 전체 | p50 (1차 · 2차) | p95 (1차 · 2차) |
|---|---|---|---|---|
| `GET /scans` | 1쪽 (20개) | 20 / 200 | 1.7 · 1.6 ms | 2.0 · 2.1 ms |
| `GET /scans` | 프로젝트·상태 필터 | 20 / 40 | 1.6 · 1.5 ms | 2.1 · 1.9 ms |
| `GET /scans` | 마지막 쪽 (page=10) | 20 / 200 | 1.6 · 1.5 ms | 1.9 · 1.9 ms |
| `GET /scans/{id}/vulnerabilities` | 필터 없음 | 20 / 771 | 4.3 · 4.0 ms | 5.5 · 5.5 ms |
| `GET /scans/{id}/vulnerabilities` | `severity=CRITICAL,HIGH` | 20 / 571 | 4.1 · 4.0 ms | 5.3 · 5.4 ms |
| `GET /scans/{id}/vulnerabilities` | `owasp=A03` | 20 / 222 | 3.9 · 3.8 ms | 5.2 · 4.8 ms |
| `GET /scans/{id}/vulnerabilities` | `path=src/routes/` | 20 / 43 | 3.1 · 3.0 ms | 4.1 · 4.3 ms |
| `GET /scans/{id}/vulnerabilities` | `includeRejected`·`size=100`·마지막 쪽 | 99 / 899 | 7.0 · 6.6 ms | 9.9 · 8.6 ms |
| `GET /projects/{id}` | 스캔 40개 프로젝트 | - | 3.2 · 3.1 ms | 4.5 · 3.7 ms |
| `GET /metrics` | 취약점 20,000건 집계 | - | 11.8 · 10.8 ms | 14.4 · 13.0 ms |

- **`/metrics` 첫 호출**: 141 · 143 ms 걸립니다. 프로세스마다 한 번 벤치마크 276건을 계산해 두기 때문이고, 그 뒤 호출은 위 표와 같습니다.
- **가장 느린 두 쿼리의 EXPLAIN ANALYZE**:
  - `/metrics` 집계(13.3ms): 사용자 한 명이 취약점을 전부 가진 조건이라 `vulnerabilities`를 순차 스캔하고 `scans`와 해시 조인합니다. 행을 다 읽어야 하는 집계라 인덱스로 줄일 여지가 없습니다.
  - 취약점 목록(2.9ms): `vulnerabilities_scan_severity_idx`로 그 스캔의 899행만 읽고, 상위 20개만 정렬(top-N heapsort)합니다.

| 업로드 파일 수 | 크기 | 탐지 수 | 업로드 응답 (POST→202) | 대기→완료 (1차 · 2차) | 파일당 |
|---|---|---|---|---|---|
| 10 | 22.3 KB | 5 | 17 · 18 ms | 122 · 110 ms | 약 11~12 ms |
| 100 | 273.4 KB | 54 | 24 · 20 ms | 873 · 892 ms | 약 9 ms |
| 300 | 826.8 KB | 160 | 38 · 36 ms | 2,465 · 2,514 ms | 약 8 ms |

대기(QUEUED→RUNNING)는 15~32ms로, 처리 시간 대부분은 워커의 분석·저장입니다. 줄일 수 있는 곳은 위 향후 과제에 적었습니다.

---

## 테스트

```bash
cd backend
npm test            # 단위 + 통합 (실제 PostgreSQL 테스트 DB·Redis·BullMQ 워커, AI 만 가짜)
npm run benchmark   # 탐지 정확도 표
npm run validate:external   # 공개 취약 프로젝트로 외부 검증 (처음 실행 시 내려받기)
npm run validate:external -- --ai --dry-run   # AI 판정 단계의 예상 호출 수·비용만 (API 호출 없음)
npm run self-scan   # VibeSec 스캐너로 backend/src·frontend/src 자체 점검 (판정 기록 scripts/self-scan-triage.ts 에 없는 새 탐지가 있으면 실패)
npm run perf        # 성능 측정 표 (테스트 DB 를 비우고 고정 데이터로 측정, 위 성능 절)
npm run lint && npm run typecheck
```

- `test/scanner.test.ts`: 벤치마크 276건, 위치 계산(HTML 속성·템플릿 포함), 시크릿 마스킹·테스트/번역 파일 처리, Supabase·Firebase·공개 환경 변수, Fetch API 요청 본문 출처(Next.js Route Handler·SvelteKit·Hono), Next.js page searchParams·동적 경로 params·서버 액션 인자, 경로·리다이렉트·URL 허용 목록 검증 공통 기준(고정 목록·허용 목록 이름·반대 뜻 이름·URL 출처 비교), 규칙 가이드의 안전한 코드가 탐지되지 않는지, 점수
- `test/ai-verifier.test.ts`: AI 응답 스키마 검증·재요청·구문 검증·추천 코드 재검사·UNVERIFIED 폴백
- `test/dependencies.test.ts`: package.json·lock 해석, OSV·npm 응답 판정(가짜 fetch), 조회 실패 시 건너뛰기
- `test/api.e2e.test.ts`: 업로드 → 워커 → 결과 조회 → 피드백 → 지표·보고서, AI 검증·의존성 점검 선택, 권한(404)·검증·413·429, 보안 헤더(정상·401·404 응답과 `/docs`, 운영 HSTS)
- `frontend/src/lib/security-headers.test.ts`: 페이지 보안 헤더(CSP·X-Frame-Options·X-Content-Type-Options·Referrer-Policy·Permissions-Policy) 설정
- `test/worker.test.ts`: 워커 2개 동시 실행 시 중복 처리 0건, 재시도/실패 기록, AI 판정 묶기·사용자별 재사용, 마이그레이션 간 RLS, 복구·정리 작업
- `test/github.test.ts`: 가짜 GitHub 서버(`test/fake-github.ts`, App JWT 를 공개 키로 검증·저장소로 좁힌 설치 토큰 확인) + 실제 워커로 Webhook 서명 401·Delivery 중복 200·실패 전달 재처리, 설치 연결(state 검증·위조 방지 409·다른 계정 409), PR 스캔(삭제·미지원·큰 파일 처리, 포크 PR)과 코멘트 작성·갱신·숨은 표식으로 찾기·이전 커밋 결과로 덮어쓰지 않기, 다른 사용자 404, 설치 삭제 정리, 시간당 한도
- `frontend/src/lib/github-setup.test.ts`: GitHub Setup URL 쿼리(설치·승인 대기·저장소 변경·잘못된 값) 해석

통합 테스트는 이름이 `_test` 로 끝나는 DB 에만 연결합니다 (`TEST_DATABASE_URL`).

---

## 협업 규칙 (GitHub)

- 브랜치: `main`(보호, PR 로만 병합) + `feature/<작업명>`
- PR → main: GitHub Actions CI 가 lint · typecheck · test · 탐지 정확도 게이트 · build 를 실행 (`.github/workflows/ci.yml`)
- 시크릿: `.env.example` 에는 키 이름만, 실제 값은 로컬 `.env`(gitignore)와 GitHub Secrets 에만 둔다

---

## 보안 설계 메모

- 비밀번호: scrypt(N=2^15, 솔트) · 로그인 실패 시 계정 존재 여부와 무관하게 같은 응답·시간
- JWT: HS256 고정, 발급자·대상 검증, 기본 만료 15분. Access Token 은 메모리에만 두고, Refresh Token(무작위 32바이트, DB 에는 SHA-256 해시만)은 `httpOnly`·`SameSite=Strict`·`Path=/api/v1/auth` 쿠키(운영은 `Secure`)로 준다. 쓸 때마다 교체하고, 이미 교체된 토큰이 30초 유예 뒤 다시 오면 탈취로 보고 그 로그인 묶음을 모두 폐기
- 업로드: 경로 정규화(`..`·드라이브 경로·제어 문자 거부), 5MB·300파일·파일당 512KB 제한, 바이너리 제외
- 폴더 업로드 시 선택한 폴더의 `.gitignore`(하위 폴더 것 포함)를 브라우저에서 읽어 **GitHub에 올라가지 않는 파일은 자동 제외** — 실제로 커밋되는 파일만 점검한다
- 실제 `.env` 파일(`.env.example` 등 견본 제외): `.gitignore` 에 있으면 자동 제외, `.gitignore` 에 없으면 GitHub에 올라가는 파일이므로 **점검에 포함하고 유출 경고**, 판단할 `.gitignore` 가 없으면 "GitHub에도 올라가는 파일인가요?"를 묻고 기본 제외
- 시크릿 마스킹: AI 로 보내는 문맥, 저장 스니펫, 분석이 끝난 보관 원문 모두 비밀번호·키 값을 가림 (따옴표 없는 `.env`·YAML 값, 사용자명 없는 `redis://:비번@` 포함)
- 요청 제한: IP 당 분당 300회, 로그인·가입은 IP 당 + **이메일 당** 10회(X-Forwarded-For 위조로 우회 불가), 스캔 요청 20회, 사용자당 진행 중 스캔 5개
- 프록시: `TRUST_PROXY=loopback` (같은 호스트의 Next.js 프록시만 신뢰). 다른 호스트의 로드밸런서 뒤에 둘 때는 그 주소로 바꿔야 IP 기반 제한이 사용자별로 동작한다
- 로그인 후 이동(`?next=`)은 URL 파서로 해석해 같은 출처만 허용 (`/\t/evil.com` 같은 우회 차단)
- 스니펫·AI 문맥은 줄당 400자로 잘라 긴 한 줄 입력에서의 정규식 지연(ReDoS)·저장 폭증을 막음
- 보안 헤더(CSP, X-Frame-Options 등)
- 보고서: 파일 이름·코드·AI 설명을 모두 HTML 이스케이프하고 `<script>` 없이 `default-src 'none'` CSP 를 넣어, 받은 파일을 열어도 업로드 코드가 실행되지 않는다. 시크릿은 마스킹된 스니펫만 싣는다
- 외부 전송: 업로드 화면에서 범위를 알리고 스캔마다 끌 수 있다. AI 검증을 끈 스캔은 API 와 워커 양쪽에서 추천 재생성을 막는다. 의존성 점검은 패키지 이름·버전만 보낸다(사내 패키지 이름이 민감하면 끄도록 안내)
- AI 판정 재사용은 같은 사용자의 스캔 사이에서만 한다 (다른 사용자의 코드에 대한 AI 설명이 섞이지 않게)
- SQL 은 모두 바인딩 파라미터, 정렬·필터는 허용 목록
- 오류 응답에 내부 예외 메시지를 노출하지 않음 (워커 실패도 오류 종류만 기록)
- GitHub 연동: Webhook 은 받은 바이트 그대로 HMAC-SHA256 을 상수 시간 비교, App private key·Webhook secret 은 서버 `.env.production` 에만 두고 로그에 남기지 않음, 설치 토큰은 PR 마다 그 저장소·최소 권한(contents 읽기·pull_requests 쓰기)으로 좁혀 받음, PR 코드는 실행하지 않고 정적 분석만(포크 PR 포함), PR 코멘트에는 코드 없이 점수·개수·규칙·위치만, 사용자당 시간당 PR 스캔 한도. 자세한 내용은 [docs/GITHUB_APP.md](docs/GITHUB_APP.md) 11장
