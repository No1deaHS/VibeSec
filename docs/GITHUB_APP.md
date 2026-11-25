# GitHub App 연동 런북 — PR 스캔과 결과 코멘트

GitHub App 을 설치한 저장소에서 PR 이 열리거나 커밋이 추가되면, VibeSec 이 **바뀐 파일만** 스캔하고 결과 요약을 PR 코멘트로 남깁니다.
이 문서는 GitHub 화면에서 할 일(클릭 순서)과 서버에서 할 일(명령)을 순서대로 적었습니다.
서버 접속·기본 배포는 [DEPLOY.md](DEPLOY.md) 를 따릅니다. 아래 주소는 지금 서버 `https://52.62.183.20.sslip.io` 기준입니다.

> 표기: **PC** = Windows PowerShell, **서버** = ssh 로 접속한 Ubuntu (`dc` 는 DEPLOY.md 4-4 의 별칭), **GitHub** = 브라우저.

## 0. 동작 한눈에 보기

```
GitHub ──Webhook──▶ POST /api/v1/webhooks/github   서명(X-Hub-Signature-256) 검증 → Delivery ID 로 중복 제거 → 큐 → 202
                         │
                  worker ├─ 연결 안 된 설치면 기록만 하고 끝
                         ├─ 설치 토큰(그 저장소 하나, contents:read·pull_requests:write)으로 PR 의 바뀐 파일만 내려받기
                         ├─ 연결한 사용자의 스캔으로 저장 (프로젝트 이름 = 저장소 이름 → 점수 추이)
                         └─ 스캔이 끝나면 PR 코멘트 작성, 같은 PR 의 다음 커밋부터는 그 코멘트를 갱신
```

| 항목 | 동작 |
|---|---|
| 처리하는 이벤트 | `pull_request` 의 opened·synchronize(커밋 추가)·reopened, `installation` 의 created·deleted·suspend·unsuspend |
| 스캔 대상 | PR 에서 바뀐 파일 (삭제된 파일 제외). 지원 형식·512KB·전체 5MB·300개 제한은 업로드와 같음 |
| 포크에서 온 PR | 코드를 실행하지 않고 정적 분석만 하므로 그대로 스캔 |
| 코멘트 내용 | 보안 점수, 심각도별 개수, 주요 취약점 5건(규칙·파일:줄), 결과 화면 링크. **코드는 넣지 않음** (공개 저장소의 코멘트는 누구나 봄) |
| 결과 화면 | 설치를 연결한 VibeSec 계정만 열림 (다른 계정은 404) |
| 남용 방지 | 사용자당 시간당 PR 스캔 30회 (`GITHUB_SCANS_PER_HOUR`). 넘으면 스캔하지 않고 코멘트로 알림 |

## 1. 준비물

- DEPLOY.md 대로 배포된 서버 (`https://52.62.183.20.sslip.io` 가 열림)
- VibeSec 계정 하나 (설치를 연결할 계정). 끝나는 기준 ④ 확인용으로 **다른 계정 하나**도 있으면 좋습니다.
- GitHub 계정, 그리고 테스트용 **개인 저장소** (6장에서 만듭니다)

## 2. 서버: Webhook secret 만들기 (App 을 만들기 전에)

GitHub App 화면에 넣을 Webhook secret 을 서버에서 무작위로 만들어 `.env.production` 에 먼저 넣습니다.

서버:
```bash
cd /opt/vibesec
# .env.production 에 GitHub App 칸이 없으면 추가 (예전 예시 파일로 만들었으면 없음)
grep -q '^GITHUB_APP_ID=' .env.production || cat >> .env.production <<'EOF'

# ── GitHub App (docs/GITHUB_APP.md) ──
GITHUB_APP_ID=
GITHUB_APP_SLUG=
GITHUB_APP_PRIVATE_KEY_BASE64=
GITHUB_WEBHOOK_SECRET=
GITHUB_SCANS_PER_HOUR=30
EOF
# Webhook secret 채우기 (빈 값일 때만)
sed -i "s/^GITHUB_WEBHOOK_SECRET=$/GITHUB_WEBHOOK_SECRET=$(openssl rand -hex 32)/" .env.production
# 이 값을 복사해 둔다 (3장에서 GitHub 에 붙여 넣음)
grep '^GITHUB_WEBHOOK_SECRET=' .env.production | cut -d= -f2
```

> ⚠ 네 값(`GITHUB_APP_ID`·`GITHUB_APP_SLUG`·`GITHUB_APP_PRIVATE_KEY_BASE64`·`GITHUB_WEBHOOK_SECRET`)을 **다 채우기 전에는 `dc up` 하지 마세요.** 일부만 채우면 api·worker 가 "GitHub App 설정이 일부만 있습니다" 오류로 시작하지 않습니다 (넷 다 비어 있으면 GitHub 연동만 꺼진 채로 정상 동작).

## 3. GitHub: App 만들기

GitHub:
1. 오른쪽 위 프로필 사진 → **Settings** → 왼쪽 맨 아래 **Developer settings** → **GitHub Apps** → **New GitHub App**
2. 아래 표대로 입력합니다. 표에 없는 칸은 비워 두거나 기본값 그대로 둡니다.

| 칸 | 값 |
|---|---|
| GitHub App name | 전 세계에서 하나뿐인 이름. 예: `VibeSec Kim` (주소 이름 slug 는 `vibesec-kim` 이 됨) |
| Homepage URL | `https://52.62.183.20.sslip.io` |
| Identifying and authorizing users → Callback URL | **비워 둠** |
| Request user authorization (OAuth) during installation | **체크하지 않음** (체크하면 Setup URL 을 쓸 수 없음) |
| Enable Device Flow | 체크하지 않음 |
| Post installation → Setup URL | `https://52.62.183.20.sslip.io/settings/github/setup` |
| Redirect on update | **체크** (저장소 선택을 바꾸면 VibeSec 으로 돌아옴) |
| Webhook → Active | **체크** |
| Webhook URL | `https://52.62.183.20.sslip.io/api/v1/webhooks/github` |
| Webhook secret | 2장에서 복사한 값 |
| SSL verification | Enable (기본값) |

3. **Permissions → Repository permissions** 에서 세 개만 바꿉니다 (나머지는 모두 No access):

| 권한 | 값 | 쓰는 곳 |
|---|---|---|
| Contents | **Read-only** | PR 에서 바뀐 파일 내용 내려받기 |
| Metadata | **Read-only** (자동으로 켜져 있음) | 저장소 기본 정보 |
| Pull requests | **Read and write** | PR 변경 파일 목록 읽기, 결과 코멘트 작성·갱신 |

   Organization permissions·Account permissions 는 모두 No access.
4. **Subscribe to events**: **Pull request** 하나만 체크. (설치 이벤트 `installation` 은 GitHub App 이면 구독하지 않아도 항상 옵니다.)
5. **Where can this GitHub App be installed?**: **Any account**
   - 개인 계정과 조직(No1deaHS) 저장소 둘 다에 설치하려면 Any account 여야 합니다. Only on this account 로 만들면 내 개인 계정에만 설치됩니다.
   - 누가 설치해도 VibeSec 계정에 연결하지 않은 설치의 PR 은 스캔하지 않습니다 (기록만 남김).
6. **Create GitHub App** 클릭
7. 만든 App 화면 맨 위 **About** 에서 두 값을 적어 둡니다.
   - **App ID** (숫자) → `GITHUB_APP_ID`
   - **Public link** `https://github.com/apps/<slug>` 의 `<slug>` → `GITHUB_APP_SLUG`

> App 을 만들면 GitHub 가 Webhook URL 로 `ping` 을 한 번 보냅니다. 아직 서버를 업데이트하지 않았으면 404 로 실패 표시가 되는데, 정상입니다. 5장에서 다시 보냅니다.

## 4. private key 받기 → 서버 .env.production 에 넣기

GitHub (같은 App 설정 화면):
1. 아래로 내려 **Private keys** → **Generate a private key** → `.pem` 파일이 PC 의 다운로드 폴더에 저장됩니다 (예: `vibesec-kim.2026-11-25.private-key.pem`).
   - 이 파일은 App 으로 로그인하는 열쇠입니다. 저장소에 커밋하거나 메신저로 보내지 마세요.

PC (PowerShell) — 서버로 옮기기 (파일 이름은 실제 이름으로):
```powershell
scp -i "$HOME\.ssh\vibesec.pem" "$HOME\Downloads\vibesec-kim.2026-11-25.private-key.pem" ubuntu@52.62.183.20:~/vibesec-app.pem
```

서버 — base64 한 줄로 바꿔 넣고, 서버의 키 파일은 지우기:
```bash
cd /opt/vibesec
chmod 600 ~/vibesec-app.pem
sed -i "s|^GITHUB_APP_PRIVATE_KEY_BASE64=$|GITHUB_APP_PRIVATE_KEY_BASE64=$(base64 -w0 ~/vibesec-app.pem)|" .env.production
shred -u ~/vibesec-app.pem
```
PC 다운로드 폴더의 `.pem` 은 지우거나 비밀번호 관리 도구 같은 안전한 곳으로 옮깁니다. 잃어버려도 GitHub 에서 새로 만들 수 있습니다 (9장).

서버 — App ID·slug 넣기 (`1234567`, `vibesec-kim` 을 3-7 에서 적은 값으로 바꿔서):
```bash
sed -i "s/^GITHUB_APP_ID=$/GITHUB_APP_ID=1234567/; s/^GITHUB_APP_SLUG=$/GITHUB_APP_SLUG=vibesec-kim/" .env.production
```

서버 — 확인 (비밀 값은 길이만 보여 줌):
```bash
grep -E '^GITHUB_(APP_ID|APP_SLUG|SCANS_PER_HOUR)=' .env.production
awk '/^GITHUB_(APP_PRIVATE_KEY_BASE64|WEBHOOK_SECRET)=/{n=$0; sub(/=.*/,"",n); v=$0; sub(/^[^=]*=/,"",v); print n": "(length(v)?"채움 ("length(v)"자)":"비어 있음")}' .env.production
ls -l .env.production   # -rw------- (600) 인지
```
- [ ] `GITHUB_APP_ID=숫자`, `GITHUB_APP_SLUG=…` 가 보인다
- [ ] private key 는 2000자 이상, Webhook secret 은 64자로 채워져 있다

## 5. 업데이트 배포 (DEPLOY.md 6장)

서버:
```bash
cd /opt/vibesec
sudo bash deploy/backup.sh   # 새 마이그레이션(008_github_app)이 있으므로 먼저 백업
git pull --ff-only
dc up -d --build
dc ps                        # 모두 running (healthy)
dc logs worker | grep '스캔 워커 시작' | tail -1   # "github":true 가 보이면 연동 켜짐
dc logs api --since 10m | grep -iE 'GitHub App|PRIVATE_KEY' || echo "설정 오류 없음"
```
- [ ] api·worker 가 재시작을 반복하지 않는다 (`dc ps` 의 STATUS 가 Up)
- [ ] worker 시작 로그에 `"github":true`

GitHub — Webhook 연결 확인:
1. App 설정 화면 → 왼쪽 **Advanced** → **Recent Deliveries**
2. 3장에서 실패한 `ping` 을 누르고 **Redeliver** → **Yes, redeliver this payload**
- [ ] Response 가 **200** 이고 본문에 `"status":"PONG"`

## 6. VibeSec 에서 설치 연결 (개인 테스트 저장소)

GitHub — 테스트 저장소 만들기:
1. 오른쪽 위 **+** → **New repository** → 이름 `vibesec-pr-test`, **Private**, **Add a README file** 체크 → **Create repository**

VibeSec (브라우저):
1. `https://52.62.183.20.sslip.io` 로그인 → 위 메뉴 **설정** → **GitHub 연결**
2. GitHub 설치 화면에서 **내 개인 계정**을 고름 → **Only select repositories** → `vibesec-pr-test` → **Install**
3. VibeSec `GitHub 연결` 화면으로 돌아와 "✅ … 의 설치를 연결했습니다" 가 보임 → **설정으로**
- [ ] 설정 화면에 내 계정과 `vibesec-pr-test` 저장소가 보인다
- [ ] (선택) AI 검증·의존성 점검 체크는 설치마다 바꿀 수 있다. AI 검증을 켜면 탐지 후보 코드와 앞뒤 12줄(비밀 값은 가림)이 Anthropic API 로 전송된다.

> 연결은 **"GitHub 연결"을 누른 뒤 15분 안에 새로 설치(또는 저장소 선택을 바꾼)한 설치**만 됩니다. App 을 GitHub 에서 먼저 설치해 두었다면 "…누른 뒤에 설치한 App 만 연결할 수 있습니다" 가 나옵니다 → 10장 표대로 App 을 제거하고 다시 연결하세요.

## 7. 조직(No1deaHS) 저장소에 설치가 막힐 때

조직은 멤버의 App 설치를 막거나 소유자 승인을 요구할 수 있습니다.

- 설치 화면에서 No1deaHS 를 고르면 **Install** 대신 **Request** 만 보이거나, VibeSec 으로 돌아왔을 때 "조직 소유자의 승인을 기다리고 있습니다" 가 나오면 막힌 것입니다.
- 소유자가 나중에 승인해도 그 설치는 자동으로 연결되지 않습니다 (남의 설치 번호를 가져다 연결하는 위조를 막으려고, "GitHub 연결"을 누른 사람이 그 자리에서 설치한 것만 연결).
- 방법은 둘 중 하나입니다.
  1. **조직 소유자(Owner)** 가 자기 VibeSec 계정으로 로그인해 **설정 → GitHub 연결 → No1deaHS** 로 직접 설치합니다. 결과는 그 소유자 계정에 쌓입니다.
  2. 끝나는 기준 확인은 **6장의 개인 테스트 저장소**로 합니다. 동작은 조직 저장소와 같습니다.
- 소유자가 요청을 처리하는 곳: GitHub → No1deaHS 조직 → **Settings** → **GitHub Apps** → 설치 요청 목록(Pending requests).

## 8. 실제 서버 점검 목록 (끝나는 기준 1~4)

### ① 취약한 코드가 든 PR 을 열면 몇 분 안에 코멘트가 달린다

GitHub (`vibesec-pr-test` 저장소):
1. **Add file** → **Create new file** → 이름 `src/app.js`, 내용:
   ```js
   const express = require('express');
   const app = express();
   app.get('/users', async (req, res) => {
     const rows = await db.query("SELECT * FROM users WHERE name = '" + req.query.name + "'");
     res.json(rows);
   });
   ```
2. **Commit changes…** → **Create a new branch for this commit and start a pull request** 선택 → **Propose changes** → **Create pull request**
3. 1~2분 기다린 뒤 PR 의 Conversation 탭을 새로고침합니다.
- [ ] App 봇(`<slug>[bot]`)이 단 코멘트에 **보안 점수**, **Critical·High·Medium·Low 개수 표**, **주요 취약점**(`SQL Injection (VS-SQLI) — src/app.js:4`), **VibeSec 에서 결과 보기** 링크가 있다
- [ ] 링크를 누르면 VibeSec 결과 화면이 열리고, **프로젝트** 메뉴에 `<내 계정>/vibesec-pr-test` 프로젝트가 생겼다

### ② 같은 PR 에 커밋을 추가하면 기존 코멘트가 갱신된다

GitHub (같은 PR):
1. **Files changed** → `src/app.js` 오른쪽 **…** → **Edit file** → 4번째 줄을 아래처럼 고침
   ```js
     const rows = await db.query('SELECT * FROM users WHERE name = $1', [req.query.name]);
   ```
2. **Commit changes…** → **Commit directly to the `<PR 브랜치>` branch** → **Commit changes**
- [ ] 1~2분 뒤 코멘트가 **새로 달리지 않고** 기존 코멘트가 바뀐다 (코멘트 옆에 `edited`, 커밋 번호가 새 커밋, 점수가 올라감)
- [ ] 프로젝트 화면의 점수 추이에 스캔이 2개 보인다

### ③ 서명이 틀린 Webhook 은 401, 같은 Delivery ID 는 한 번만 처리

PC (PowerShell) — 서명이 틀린 요청:
```powershell
curl.exe -s -o NUL -w "%{http_code}`n" -X POST https://52.62.183.20.sslip.io/api/v1/webhooks/github -H "content-type: application/json" -H "x-github-event: ping" -H "x-github-delivery: manual-test-1" -H "x-hub-signature-256: sha256=0000" --data "{}"
```
- [ ] `401`

GitHub — 같은 전달 다시 보내기:
1. App 설정 → **Advanced** → **Recent Deliveries** → ①에서 온 `pull_request.opened` 를 누름 → **Redeliver**
- [ ] Response **200**, 본문에 `"status":"DUPLICATE"` (다시 스캔하지 않음)

서버 — 기록 확인:
```bash
dc exec postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT received_at, event, action, status, note, scan_id FROM webhook_events ORDER BY received_at DESC LIMIT 10"'
```
- [ ] 같은 Delivery ID 는 한 줄뿐이고, PR 이벤트는 `PROCESSED` (`스캔 요청 (파일 N개)`)

### ④ 결과 링크는 설치를 연결한 계정만 볼 수 있다

브라우저:
1. 코멘트의 결과 링크를 연결한 계정으로 연다 → 결과가 보임
2. 시크릿 창(또는 다른 브라우저)에서 **다른 VibeSec 계정**으로 로그인(없으면 회원가입)한 뒤 같은 링크를 연다
- [ ] 다른 계정에서는 "스캔을(를) 찾을 수 없습니다" (API 404). 로그인하지 않으면 로그인 화면으로 간다

### 추가: 연결 해제·설치 삭제

- VibeSec **설정 → 연결 해제**: 이후 PR 은 스캔하지 않습니다 (지난 결과는 남음).
- GitHub **Settings → Applications → Installed GitHub Apps → Configure → Uninstall**: VibeSec 이 `installation.deleted` 를 받아 연결을 자동으로 지웁니다.

## 9. 운영 메모

**로그 보기** (서버):
```bash
dc logs worker --since 1h | grep -E 'GitHub 이벤트 처리|PR 코멘트'   # 이벤트별 결과(note)·코멘트 작성/갱신
dc logs api --since 1h | grep -E 'Webhook|GitHub'                     # 서명 불일치·설치 연결
```

**private key 교체** (유출이 의심되거나 정기 교체):
1. GitHub App 설정 → Private keys → **Generate a private key** (새 키) → 4장대로 서버 `~/vibesec-app.pem` 으로 옮김
2. 이미 값이 있으므로 `=$` 대신 `=.*` 로 덮어씀:
   ```bash
   sed -i "s|^GITHUB_APP_PRIVATE_KEY_BASE64=.*|GITHUB_APP_PRIVATE_KEY_BASE64=$(base64 -w0 ~/vibesec-app.pem)|" .env.production && shred -u ~/vibesec-app.pem
   dc up -d   # api·worker 만 새 값으로 다시 시작
   ```
3. GitHub 에서 예전 키 **Delete**

**Webhook secret 교체**: 서버에서 새 값 만들기(`sed -i "s/^GITHUB_WEBHOOK_SECRET=.*/GITHUB_WEBHOOK_SECRET=$(openssl rand -hex 32)/" .env.production`) → 값 확인(`grep '^GITHUB_WEBHOOK_SECRET=' .env.production | cut -d= -f2`) → GitHub App 설정의 Webhook secret 에 붙여 넣고 저장 → `dc up -d`. 두 곳을 바꾸는 사이에 온 전달은 401 로 실패하므로 Recent Deliveries 에서 Redeliver 합니다.

**시간당 한도**: `.env.production` 의 `GITHUB_SCANS_PER_HOUR` 를 바꾸고 `dc up -d`.

## 10. 문제 해결

| 증상 | 원인·해결 |
|---|---|
| Recent Deliveries 가 **401** | Webhook secret 이 서로 다름 → 9장 "Webhook secret 교체" 로 두 곳을 같은 값으로 |
| Recent Deliveries 가 **404** | 서버를 아직 업데이트하지 않았거나 GITHUB_* 네 값이 비어 연동이 꺼짐 → 4·5장 |
| api·worker 가 계속 재시작, 로그에 "GitHub App 설정이 일부만 있습니다" | 로그에 나온 빠진 값을 채우고 `dc up -d` |
| 로그에 "GITHUB_APP_PRIVATE_KEY_BASE64 를 읽을 수 없습니다" | base64 가 여러 줄로 들어갔거나 다른 파일 → `base64 -w0` 로 다시 넣기 |
| 연결 화면 "…누른 뒤에 설치한 App 만 연결할 수 있습니다" | 예전에 GitHub 에서 직접 설치한 App → GitHub **Settings → Applications → Installed GitHub Apps → Configure → Uninstall** 후 VibeSec 에서 다시 **GitHub 연결** |
| 연결 화면 "연결 요청이 만료되었거나 올바르지 않습니다" | 15분이 지났거나 이미 쓴 연결 요청 → 설정에서 **GitHub 연결** 을 다시 누름 |
| 연결 화면 "다른 VibeSec 계정에 이미 연결된 설치입니다" | 그 계정의 설정 화면에서 **연결 해제** 후 다시 연결 |
| PR 에 코멘트가 안 달림 | 8-③ 의 `webhook_events` 조회로 note 확인: `VibeSec 사용자에 연결되지 않은 설치` → 6장 연결 / `처리 실패 (GitHub API 403)` → App 권한(Pull requests: Read and write) 확인, 권한을 바꿨다면 설치한 계정에서 새 권한을 승인(Accept new permissions) / `시간당 PR 스캔 한도 초과` → 한 시간 뒤 커밋 추가 |
| 코멘트에 "이번 변경에는 VibeSec 이 분석하는 파일이 없습니다" | PR 에 .js·.ts·.html·.env·.json·.sql 등 분석 대상 파일이 없음 (정상) |

## 11. 보안 메모

- **비밀 값**: App ID·private key·Webhook secret 은 서버의 `.env.production`(권한 600)에만 둡니다. 저장소·이미지·로그에는 들어가지 않습니다 (토큰·키는 HTTP 헤더에만 싣고, 로컬 운영 구성에서 전체 로그를 검색해 0건 확인).
- **Webhook**: 받은 바이트 그대로 HMAC-SHA256 을 계산해 상수 시간으로 비교합니다. 같은 Delivery ID 는 한 번만 처리하고, 처리에 실패(FAILED)한 전달만 재전송으로 다시 받습니다.
- **설치 토큰**: PR 마다 그 저장소 하나, `contents:read`·`pull_requests:write`·`metadata:read` 로만 좁혀 받습니다 (1시간짜리, 메모리에만 보관).
- **포크 PR**: 코드를 실행하지 않고 내려받은 텍스트를 정적 분석만 합니다. 공개 저장소에 PR 을 마구 열어 AI 비용을 쓰게 하는 것은 시간당 한도로 막습니다.
- **설치 연결 위조 방지**: Setup URL 의 `installation_id` 는 주소에 붙어 오는 값이라 위조할 수 있습니다 (GitHub 문서 경고). 그래서 ① 로그인한 사용자에게 발급한 15분짜리 일회용 state 가 맞아야 하고 ② GitHub API 로 그 설치가 실제로 있는지 확인하고 ③ state 발급 뒤에 설치(또는 설정 변경)된 설치만 새로 연결하며 ④ 이미 다른 계정에 연결된 설치는 거절합니다. 남은 위험: 피해자가 설치한 직후 몇 초 사이에 공격자가 그 설치 번호를 맞히면 먼저 연결할 수 있습니다. GitHub 가 권하는 더 강한 방법(설치한 사용자의 user access token 으로 설치 소유를 확인)은 OAuth 가 필요해 README 의 향후 과제로 남겼습니다.
- Setup 화면 주소(`…/settings/github/setup?…&state=…`)는 Caddy 접속 로그에 남을 수 있지만, state 는 한 번 쓰면 지워지므로 다시 쓸 수 없습니다.
- **한계**: 바뀐 파일만 보므로, 바뀌지 않은 다른 파일과 함께 봐야 하는 판정(예: 다른 SQL 파일에서 켠 RLS)은 전체 업로드 스캔과 다를 수 있습니다. 변경 파일이 300개를 넘으면 처음 300개만 봅니다.
