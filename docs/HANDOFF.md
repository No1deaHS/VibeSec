# VibeSec 인수인계 문서 (2026-12-02 기준)

새 대화(Claude 또는 Claude Code)를 시작할 때 이 문서를 먼저 붙여 넣거나 읽게 한다.

## 1. 프로젝트 한 줄 요약
- **VibeSec**: AI 보조 코딩(바이브 코딩)으로 만든 코드를 올리면 정적 분석(AST)이 의심 코드를 넓게 잡고, AI(Claude)가 실제 취약 여부를 판정해 수정 코드를 추천하고, 그 수정 코드를 다시 검사하는 웹 서비스
- HS프로젝트학기제 2026-2학기, 팀 No1dea (김인규·이경훈·김석범), 지도교수 이수종
- 저장소: `github.com/No1deaHS/VibeSec` (비공개), 기본 브랜치 `main`
- 기술: Node.js·TypeScript·Fastify / Next.js·Tailwind / PostgreSQL 16 / Redis+BullMQ / Babel AST / Claude API(기본 `claude-opus-5-5`) / Docker Compose + Caddy

## 2. 작업 방식 (지금까지 굳어진 규칙)
- 로컬 Claude Code가 `feature/<작업명>` 브랜치에서 작업 → PR → (리뷰) → main에 **병합 커밋(merge)** 방식으로 머지
- 지시문에는 항상 **[끝나는 기준]**과 **[이번에 하지 않을 것]**을 적는다. 하지 않은 것은 README "향후 과제"에만 적는다 (10주차에 PR 10개 동안 맴돈 경험 때문)
- 서버에는 Claude Code가 접속하지 않는다. 런북을 만들면 사람이 SSH로 실행한다
- 사용량 절약: 작업 하나 끝나면 `/clear`, 중간 검사는 바뀐 부분만, 전체 검사는 PR 직전 한 번, `validate:external`은 탐지 규칙을 바꿨을 때만

## 3. 운영 서버
| 항목 | 값 |
|---|---|
| 주소 | **https://vibesec.online** (첫 배포 2026-11-25 은 IP 기반 주소, 이후 이 도메인으로 바꿈) |
| 도메인 | `vibesec.online` (가비아). DNS: A 레코드 `@` → `52.62.183.20`, **AAAA 레코드는 두지 않음**(8장). 만료일과 자동 연장은 가비아에서 확인 |
| 클라우드 | AWS Lightsail, **시드니**(무료 플랜이라 서울 불가), Ubuntu 24.04 LTS, 4GB·2vCPU·80GB, 월 24 USD |
| 비용 | 무료 플랜 크레딧 100 USD·182일. 업그레이드 안 하면 크레딧 넘는 청구 없음. 끝나면 **인스턴스와 고정 IP 둘 다 삭제** |
| 고정 IP | `52.62.183.20` (vibesec-ip), 인스턴스 이름 `vibesec-server` |
| 방화벽 | Lightsail: TCP 22·80·443 (IPv4·IPv6) / 서버 ufw: 22·80·443(tcp·udp) |
| 접속 | PC PowerShell: `ssh -i "$HOME\.ssh\<키파일>.pem" ubuntu@52.62.183.20` |
| 코드 위치 | `/opt/vibesec` (GitHub 읽기 전용 fine-grained 토큰으로 clone, 토큰 만료 약 60일) |
| 설정 | `/opt/vibesec/.env.production` (비밀 값은 **서버에만**, 채팅·스크린샷 금지) |
| 명령 별칭 | `dc` = `docker compose --env-file /opt/vibesec/.env.production -f /opt/vibesec/docker-compose.prod.yml` |
| 백업 | 매일 03:30 cron, `/var/backups/vibesec`, 7일 보관 |
| 런북 | `docs/DEPLOY.md` (배포·업데이트·롤백·복구), `docs/GITHUB_APP.md` (GitHub App) |
| Anthropic API 키 | 서버 `.env.production` 에 `ANTHROPIC_API_KEY` 설정 완료 (2026-11-25) |
| GitHub App | 실서버 점검(`docs/GITHUB_APP.md` 8장 ①~④) 통과 (2026-11-25) |

업데이트 배포: `sudo bash deploy/backup.sh` → `git pull --ff-only` → `dc up -d --build` → `dc ps`

아직 안 한 것: AWS 루트 MFA(무료 플랜이라 메뉴를 못 찾음). Anthropic 콘솔의 월 사용 한도가 설정돼 있는지 시연 전에 한 번 확인

## 4. 성과 지표 (공식 수치)
| 지표 | 목표 | 현재 |
|---|---|---|
| REST API | 15개 이상 | **29개** (Swagger 에 29개 모두 한국어 summary·설명·태그) |
| 탐지 취약점 | 10종 이상 | **18종** (코드 16 + 의존성 2, OWASP Top 10 2021) |
| 탐지 정확도 | 80% 이상 | 외부 검증 Recall **32/32**, Precision 정적 **85.7%** → AI 판정 후 **100%** (Opus 5.5) |
| 배포·문서 | 배포 URL, Swagger, README | ✅ 배포 URL, `/docs` Swagger, README·사용자 가이드(`docs/USER_GUIDE.md`)·런북 2개 |
| 조회 API 응답 시간 | p95 500ms 이하 | p95 **15ms 이내** (스캔 200·취약점 2만 건, `npm run perf`) |

- 내부 벤치마크 **276건** Precision·Recall 100% (CI 게이트: 10종 이상·80% 이상)
- 테스트: backend 464 + frontend 70 = **534개**
- 테이블: **12개**
- ⚠ 예전 수치(외부 검증 Precision 92.0%, 테스트 403개, 벤치마크 217건)는 포트폴리오 PDF·중간보고서에 남아 있음. 92.0%는 정답 기록 오류 7건을 정정하기 전 값

## 5. 주차별 진행과 근거 PR
| 주차 | 계획서 목표 | 한 일 | 근거 |
|---|---|---|---|
| 1~4 | 기술 학습, 요구명세·DB/API 설계 | 설계서(API 27·테이블 9), 4주차 지도교수 피드백(MVP 축소 등) | 보고서 제출 완료 |
| 5 | 핵심 백엔드 API·기본 UI | MVP(업로드→비동기 스캔→결과), API 15·테이블 4·규칙 12종 | PR #2 (`e3dba17`) |
| 6 | 피드백 정리·개선 방향 | HTML XSS, 외부 검증 도입, 규칙 14종 | PR #3·#4 |
| 7 | 중간 점검·버그·UI/UX | zip, SSE, 추천 재생성, Refresh Token, 프로젝트 추이 | PR #5 (`6b612fc`) |
| 8 | 백엔드 로직·DB 고도화 | AI 판정 재사용, 추천 재검사, 외부 전송 선택, HTML·SARIF 보고서 | PR #6 |
| 9 | 추가 요구사항·신규 기능 | 바이브 코딩 스택 규칙, 의존성 점검(18종), 가이드 공개 페이지·SEO, 결함 2건 | PR #6~#8 |
| 10 | 통합 테스트·보안 점검 | Route Handler 본문 추적(SSRF 미탐 수정), 검증 인식 강화(#9~#14), 자체 보안 점검·audit 0건·보안 헤더(#15), AI 포함 정확도 측정·비용 실측(#16·#17), 정답 기록 정정(#18) | PR #9~#18 |
| 11 | 피드백 반영·서버 안정화 | docker compose 운영 배포 구성·런북(#19), **Lightsail 실배포**, GitHub App PR 스캔·코멘트(#20, 실서버 점검 ①~④ 통과 11/25) | PR #19·#20 |
| 12 | DB·성능 최적화 | 성능 측정 스크립트(`npm run perf`), 조회 API p95 15ms 이내(기준 500ms)로 개선 불필요, 300개 파일 스캔 약 2.5초 | PR #21 |
| 13 | 문서화 | README 맨 위 정리(소개·주소·핵심 기능·성과 지표·문서 목록), 사용자 가이드(`docs/USER_GUIDE.md`), Swagger 설명 빠진 14개 채움, 정확도·성능 기록을 `docs/ACCURACY.md`·`docs/PERFORMANCE.md` 로 분리, 문서 수치 확인 / GitHub PR 스캔 결과 화면 맨 위 "PR 로 돌아가기"(같은 탭, 스캔 응답에 `pullRequest`) / 로그인 없이 보는 체험 안내 `/tryout`(만족도 설문, 응답은 저장 안 하고 글로 복사) | PR #22·#23·#24 |

보고서: 3~9주차 보고서·세부사항 보고서, 중간보고서(11/02 제출) 완료. **10~13주차는 13주차 작업이 끝난 뒤 한 번에** 만든다. 형식은 세부사항 보고서 내용을 주차 보고서(양식3) 한 파일에 넣는 방식. 양식(.hwp/.hwpx)은 그때 다시 올려야 함.

## 6. 지금 진행 중
PR #24 머지 완료(4a14ffe, 체험 안내 `/tryout`). 운영 주소를 `https://vibesec.online` 으로 바꾼 문서 PR(`feature/domain-vibesec-online`) 리뷰·머지 대기 (서버 배포·인증서 발급은 끝남). 만족도 평가 참여자에게는 `https://vibesec.online/tryout` 을 보내고, 응답은 참여자가 복사해 보낸 글로 받는다. GitHub App 실서버 점검은 통과(2026-11-25)

## 7. 남은 할 일 (우선순위)
1. ~~PR #20 실제 점검 → 머지~~ 완료 (점검 ①~④ 통과 2026-11-25, 시연 하이라이트: PR에 봇 코멘트)
2. ~~Anthropic API 키~~ 서버 설정 완료 (2026-11-25). 월 사용 한도는 콘솔에서 확인
3. ~~12주차: 성능 측정·개선~~ 완료 (PR #21, 개선 불필요)
4. ~~13주차: 문서화~~ 완료 (PR #22)
5. PR #24 머지 → 서버 업데이트 배포(`docs/DEPLOY.md` 6장) → `/tryout` 확인(서비스 주소 표기가 운영 주소인지, 설문 "응답 복사"), 실제 PR 코멘트 링크로 "PR 로 돌아가기"(PR #23)도 아직 안 봤으면 함께 확인
6. GitHub App 설정(GitHub → Developer settings → GitHub Apps)의 Homepage URL·Setup URL·Webhook URL 이 `https://vibesec.online` 기준인지 확인 (`docs/GITHUB_APP.md` 3장 표). 예전 주소로 남아 있으면 Webhook 이 실패해 PR 코멘트가 달리지 않을 수 있음
7. 만족도 평가: `/tryout` 링크를 참여자에게 보내고 받은 응답 글을 모아 정리 (보고서용)
8. 10~13주차 보고서, 포트폴리오 PDF 수치 갱신(85.7%/100%, 테스트 534개, API 29개, 배포 URL `https://vibesec.online`)
9. 선택: CI/CD 자동 배포, strix 보안 점검(본인 서버 주소에만), MFA

## 8. 알려진 한계 (README "향후 과제"에 있음)
- 오염 추적은 함수 하나 안에서만 (export 안 한 도우미 함수로 넘긴 값은 놓침)
- 이름 기반 검사 함수(isAllowedHost 등)는 같은 파일 정의만 믿음 → 가져온 정상 검사 함수도 정적 단계에서 탐지됨(AI가 거름)
- `var.` 변수 참조를 시크릿으로 잡는 오탐, AI의 시크릿 판정 보수화
- AI 판정이 데모·시드 자격 증명 13건을 걸렀음 → 일반 서비스 코드에서도 걸러지는지 미확인
- PR 스캔은 바뀐 파일만 봄 (다른 파일과 함께 봐야 하는 판정은 전체 업로드와 다를 수 있음)
- GitHub 설치 연결: "연결" 버튼을 누르고 15분 안에 남이 설치했는데 그 사람이 연결을 끝내지 않으면, 이론상 installation_id를 맞혀 가로챌 여지가 있음(확률 낮음). 근본 해결은 OAuth(향후 과제)
- 백업이 같은 서버에만 있음 (중요 시점에 PC로 내려받기)
- 도메인에 AAAA(IPv6) 레코드 두지 않기 (IPv6 사용자가 같은 IP로 보여 요청 제한 공유)
- Next.js 페이지 CSP에 `unsafe-inline` 남음 (nonce 방식 필요)
- `/metrics`는 요청마다 전체 집계, 스캔 저장은 행 단위 쿼리 (데이터가 늘면 다시 측정)
