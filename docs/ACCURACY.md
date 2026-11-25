# 탐지 정확도 측정 기록

VibeSec 의 탐지 정확도를 어떻게 재고 어떤 결과가 나왔는지 시점별로 남긴 기록입니다. 요약은 README [성과 지표](../README.md#성과-지표), 측정 명령은 `backend` 폴더에서 `npm run benchmark`·`npm run validate:external` 입니다.

## 지표 정의

| 지표 | 정의 | 측정 |
|---|---|---|
| **탐지 정확도** | 라벨된 벤치마크의 Recall = TP/(TP+FN), Precision = TP/(TP+FP) | `npm run benchmark` (CI 게이트: 10종 이상, 둘 다 80% 이상) |
| **채택률** | 채택(ACCEPTED) ÷ 유효 추천(VALID)이 제공된 취약점 수 | 상세 화면 "추천 코드 채택" → `PATCH` 기록 → `GET /metrics` |

보조 지표: 오탐 신고율(실사용 정확도), 스캔 완료율(운영 지표).

## 내부 벤치마크

현재 벤치마크 결과: 코드 규칙 16종 · 276건 · Precision 100% · Recall 100% (의존성 규칙 2종은 외부 데이터라 제외, 가짜 OSV·npm 응답으로 단위·통합 테스트).
> ⚠ 벤치마크 샘플은 탐지 규칙과 같은 작성자가 만들었으므로 내부 측정치입니다. 그래서 아래 외부 검증을 함께 봅니다.

## 외부 검증 (공개 취약 프로젝트)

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

### AI 판정까지 포함한 측정 (`--ai`)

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
| 데모·시드·테스트 자격 증명 | 13 | Juice Shop `users.yml` 시드 비밀번호 5건 · `login.ts` 챌린지 정답 비교값 5건 · NodeGoat `db-reset.js` 시드 2건 · 테스트용 ZAP API 키 1건 | 기준 차이. AI 가 "교육용 앱의 공개 데모 데이터"라는 프로젝트 맥락으로 판단 (README [향후 과제](../README.md#향후-과제)) |

- **실제 비용**: 시험 실행 10묶음 + 나머지 101묶음 = 요청 139회 (재요청 약 25%), 입력 214,845 · 출력 95,005 토큰, **약 $2.76**, 약 6분 30초. 요청당 평균 입력 약 1,550 · 출력 약 680 토큰
- **예상 비용** (`--dry-run`, 위 실측으로 보정, 109묶음 기준): Opus 5.5 약 $2.3~3.6 · Sonnet 5.5 약 $1.2~1.8 (Sonnet 은 thinking 양이 달라 실측과 차이가 날 수 있음)
