# 시연용 샘플: sample-shop

"바이브 코딩으로 빨리 만든 것 같은" 작은 쇼핑몰(Next.js App Router + Express)입니다. 최종 발표에서 **업로드 → 탐지 → AI 판정 → 추천 코드 재검사** 흐름을 3분 안에 보여 주려고 **일부러 취약하게** 만들었습니다.

> ⚠ **실행하지 마세요.** `npm install`도 하지 않습니다. 키와 주소는 모두 가짜입니다.
> - 키: `sk-demo-…`
> - 주소: 예약 도메인 `.invalid`
>
> 이 폴더는 lint·typecheck·self-scan·벤치마크·CI 대상이 아닙니다. 모두 `backend/`·`frontend/` 안만 봅니다.

## 업로드용 zip 만들기

```bash
cd backend
npm run demo:zip    # → demo/sample-shop.zip (이 README 는 빼고 12개 파일, 커밋하지 않음)
```

**새 스캔** 화면에서 **zip 파일 선택**으로 `sample-shop.zip`을 고르면, 프로젝트 이름이 `sample-shop`으로 채워집니다. `.gitignore`는 업로드 화면이 읽기만 하고 보내지 않으므로 분석 대상은 11개입니다.

## 시연 순서 (약 3분)

1. **업로드**
   - 새 스캔 → zip 선택 → **AI 검증 사용**과 **의존성 점검**을 켜고 → **보안 점검 시작**
   - 진행 단계가 정적 분석 → AI 검증 n/전체 → 점수 계산으로 바뀌는 것을 보여 줍니다.
2. **결과**: 보안 점수와 심각도 분포를 봅니다. 그다음 **AI 오탐 판정 포함**을 체크해 AI가 거른 2건(아래 7·8번)을 보여 줍니다.
3. **추천 코드**: SQL Injection(1번) 상세 화면에서 원본 ↔ 추천 코드와 "✓ 구문 검증을 통과한 추천 코드" 표시를 보여 주고, **추천 코드 채택**을 누릅니다.
4. (시간이 남으면) **HTML 보고서** 내려받기

## 의도한 탐지와 기대 판정

**실제 정적 분석**: 2026-12-06 로컬 서버(main 기준)에서 위 zip을 화면으로 업로드했습니다. 조건은 AI 검증 끔, 의존성 점검 켬이고, 결과 화면에서 읽었습니다.
**기대 AI 판정**: AI 판정은 비용이 들어 돌리지 않았으므로, 예상한 값입니다.

| # | 파일:줄 | 넣은 것 | 기대 AI 판정 | 실제 정적 분석 |
|---|---|---|---|---|
| 1 | `server/routes/products.js:10` | 검색어를 문자열로 이어 붙인 SQL을 `pool.query(sql)`로 실행 | CONFIRMED | ✅ 탐지 — `VS-SQLI` 치명 |
| 2 | `app/search/page.tsx:9` | 주소의 검색어(`searchParams.q`)를 `dangerouslySetInnerHTML`로 출력 | CONFIRMED | ✅ 탐지 — `VS-XSS` 높음 |
| 3 | `app/api/link-preview/route.ts:6` | Route Handler에서 `await req.json()`으로 받은 `url`을 그대로 `fetch` | CONFIRMED | ✅ 탐지 — `VS-SSRF` 높음 |
| 4 | `lib/payments.js:2` | 결제 API 키 하드코딩 (`PAYMENT_API_KEY = 'sk-demo-…'`, 가짜 값) | CONFIRMED (아래 주의) | ✅ 탐지 — `VS-SECRET` 치명 |
| 5 | `server/routes/downloads.js:11` | 요청의 파일명(`req.query.file`)으로 만든 경로를 `fs.readFile` | CONFIRMED | ✅ 탐지 — `VS-PATH` 높음 |
| 6 | `package.json:13` | `lodash` 4.17.15 (알려진 취약 버전) | AI 대상 아님 (외부 취약점 DB 로 판정, 화면에 "AI 미검증") | ✅ 탐지 — `VS-VULN-DEP` 높음 (OSV 5건, "4.18.0 이상으로 올리세요") |
| 7 | `app/api/product-image/route.ts:10` | **안전한데 의심받는 코드**: 다른 파일(`lib/allowlist.ts`)의 고정 허용 목록(https + 우리 이미지 호스트 2개)으로 검사한 뒤 `fetch` | **REJECTED** | ✅ 탐지 — `VS-SSRF` 높음 (정적 분석은 다른 모듈의 검사 함수를 이름만으로 믿지 않음) |
| 8 | `server/routes/catalog.js:11` | **안전한데 의심받는 코드**: 목록이 바뀌었는지만 보는 ETag 용 MD5 (보안 용도 아님) | **REJECTED** | ✅ 탐지 — `VS-CRYPTO` 보통 |

탐지되지 않아야 하는 곳도 그대로였습니다. 탐지가 없었던 곳은 다음과 같습니다.
- `server/routes/products.js`의 상품 상세(자리표시자 `$1` 사용)
- `lib/allowlist.ts`, `lib/db.js`, `server/index.js`
- `package.json`의 나머지 의존성

**점수**
- **AI 없이**: **53점**입니다(치명 2 · 높음 5 · 보통 1, 총 8건).
- **AI 판정 후**: 7·8번이 REJECTED 되면 치명 2 · 높음 4로 **약 60점**입니다. AI가 심각도를 조정하면 달라질 수 있습니다.

**주의**
- **4번 키**: 값에 `demo`가 들어 있습니다. 그래서 AI가 "예시 값"으로 보고 REJECTED 할 수도 있습니다. 외부 검증에서도 데모·시드 자격 증명이 걸러진 적이 있습니다(README 향후 과제). 코드는 실제 결제 요청의 `Authorization` 헤더에 쓰이게 만들었습니다.
- **6번 의존성**: OSV.dev 데이터는 계속 바뀝니다. 시연 전에 한 번 업로드해 확인합니다. 처음에 `next` 15.5.7을 넣었다가 알려진 취약점 37건이 함께 잡혀, 취약한 의존성이 lodash 하나만 되도록 15.5.29로 올렸습니다. 다른 의존성에 새 취약점이 공개되면 탐지가 늘어날 수 있습니다.
- **AI 검증을 켜면**: 1~5번과 7번의 코드 조각과 앞뒤 12줄이 Anthropic API로 전송됩니다. 모두 이 샘플 코드라 민감한 내용은 없습니다.

## 파일 (12개)

| 파일 | 역할 |
|---|---|
| `package.json` | 의존성 (6번) |
| `.gitignore` | 업로드 화면이 읽어 제외 규칙에 씀 |
| `app/search/page.tsx` | 검색 결과 화면 (2번) |
| `app/api/link-preview/route.ts` | 리뷰 링크 미리보기 API (3번) |
| `app/api/product-image/route.ts` | 상품 이미지 크기 확인 API (7번) |
| `lib/allowlist.ts` | 이미지 호스트 허용 목록 |
| `lib/payments.js` | 결제 요청 (4번) |
| `lib/db.js` | DB 연결 (환경 변수) |
| `server/index.js` | Express 서버 |
| `server/routes/products.js` | 상품 검색·상세 (1번) |
| `server/routes/catalog.js` | 진열 목록 + ETag (8번) |
| `server/routes/downloads.js` | 영수증 내려받기 (5번) |
