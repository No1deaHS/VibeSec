# VibeSec 배포 런북 — 가상 서버 한 대 (Ubuntu 24.04 LTS + docker compose)

명령은 블록 단위로 그대로 복사해 붙여 넣으면 됩니다.
- `PC (PowerShell)` 블록: 내 Windows PC 에서 실행
- `서버` 블록: ssh 로 접속한 서버에서 실행

`<서버IP>`·`<도메인>` 처럼 꺾쇠로 쓴 부분만 실제 값으로 바꿉니다.

## 0. 구성 한눈에 보기

```
브라우저 ──443──▶ caddy (HTTPS, Let's Encrypt 자동 발급·갱신)
                   ├─ /api/* · /docs ─▶ api (Fastify, 시작할 때 DB 마이그레이션 자동 적용)
                   └─ 그 밖의 페이지 ─▶ web (Next.js)
                                        api ─▶ postgres · redis ◀─ worker (스캔·AI 검증·의존성 점검)
```

| 파일 | 내용 |
|---|---|
| `docker-compose.prod.yml` | 운영 서비스 6개: caddy·web·api·worker·postgres·redis |
| `deploy/Caddyfile` | HTTPS·라우팅 설정 |
| `backend/Dockerfile` | API·워커 공용 이미지 (시작 명령만 다름) |
| `frontend/Dockerfile` | Next.js standalone 이미지 |
| `.env.production.example` | 운영 환경 변수 키 목록 (서버에서 복사해 값을 채움) |
| `deploy/backup.sh` | PostgreSQL 백업 (7일 보관) |

- **외부에 열리는 포트는 caddy 의 80·443 뿐입니다.** web·api·worker·postgres·redis 는 docker 내부 네트워크에만 있습니다.
- postgres·redis 네트워크(`private`)는 인터넷과도 연결되지 않습니다.
- `/api` 를 Next.js 를 거치지 않고 api 로 바로 보내는 이유: Next.js rewrites 프록시는 30초가 지나면 요청을 끊어서, 스캔 진행 SSE 가 도중에 끊깁니다.
- 모든 서비스는 `restart: unless-stopped` 입니다. 서버를 재부팅하면 docker 와 함께 자동으로 다시 뜹니다.

## 1. 준비물

| 항목 | 권장 |
|---|---|
| 서버 | Ubuntu 24.04 LTS, 2 vCPU · 메모리 2GB 이상 (4GB 권장) · 디스크 20GB 이상, 공인 IP |
| 접속 키 | 클라우드에서 서버를 만들 때 받은 SSH 개인 키 파일 (예: `vibesec.pem`), 접속 사용자 이름 (Ubuntu 이미지는 보통 `ubuntu`) |
| 클라우드 방화벽 (보안 그룹·ACL) | 인바운드 **TCP 22·80·443** (+ HTTP/3 용 UDP 443) 만 허용 |
| 도메인 | A 레코드 → 서버 공인 IP. 도메인이 없으면 `<서버IP>.sslip.io` 사용 (아래 4-2) |
| AI 검증 키 (선택) | Anthropic API 키. 없으면 AI 검증 없이 정적 분석 결과만 저장 |

## 2. Windows PowerShell 에서 SSH 로 접속하기

Windows 10·11 에는 OpenSSH 클라이언트가 들어 있습니다 (`ssh -V` 로 확인).

### 2-1. 키 파일 두기·권한 정리 (처음 한 번)

개인 키는 나만 읽을 수 있어야 합니다. 권한이 넓으면 ssh 가 `UNPROTECTED PRIVATE KEY FILE` 오류를 내고 키를 쓰지 않습니다.

PC (PowerShell):
```powershell
New-Item -ItemType Directory -Force "$HOME\.ssh" | Out-Null
Move-Item "$HOME\Downloads\vibesec.pem" "$HOME\.ssh\vibesec.pem"   # 받은 키 파일 위치·이름에 맞게
icacls "$HOME\.ssh\vibesec.pem" /inheritance:r /grant:r "$($env:USERNAME):(R)"
```

### 2-2. 접속

PC (PowerShell):
```powershell
ssh -i "$HOME\.ssh\vibesec.pem" ubuntu@<서버IP>
```
처음 접속하면 서버 지문(fingerprint)을 묻습니다. `yes` 를 입력합니다.

### 2-3. 짧은 이름으로 접속하기 (선택)

PC (PowerShell):
```powershell
@"
Host vibesec
    HostName <서버IP>
    User ubuntu
    IdentityFile ~/.ssh/vibesec.pem
"@ | Add-Content -Encoding ascii "$HOME\.ssh\config"
ssh vibesec
```
이후 `ssh vibesec` 만으로 접속합니다. 파일 복사는 `scp vibesec:<서버 경로> .` 로 합니다.

> 키 파일이 없고 직접 만들려면 `ssh-keygen -t ed25519 -f "$HOME\.ssh\vibesec"` 로 만듭니다.
> 그다음 `$HOME\.ssh\vibesec.pub` 내용을 클라우드 콘솔의 SSH 키 등록란(또는 서버의 `~/.ssh/authorized_keys`)에 넣습니다.

## 3. 서버 처음 준비 (한 번)

### 3-1. 패키지 업데이트 · 시간대

서버:
```bash
sudo apt-get update && sudo apt-get -y upgrade
sudo timedatectl set-timezone Asia/Seoul   # 백업 cron 시각을 한국 시간으로
```
`upgrade` 뒤에 재부팅이 필요하다고 나오면 `sudo reboot` 하고 1~2분 뒤에 다시 접속합니다.

### 3-2. 메모리가 4GB 미만이면 swap 추가

이미지 빌드(Next.js·TypeScript) 중 메모리가 부족하면 빌드가 `Killed`(exit 137)로 멈춥니다.

서버:
```bash
free -h   # Mem 의 total 이 4GB 미만이면 아래를 실행
sudo fallocate -l 2G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
free -h   # Swap 2.0Gi 확인
```

### 3-3. Docker 설치 (공식 apt 저장소)

서버:
```bash
sudo apt-get install -y ca-certificates curl git
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
sudo tee /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker   # 재부팅 때 docker 자동 시작
sudo usermod -aG docker "$USER"      # sudo 없이 docker 명령 사용
exit
```
docker 그룹 권한은 다시 접속해야 적용됩니다. 다시 접속한 뒤 확인합니다.

서버:
```bash
docker --version && docker compose version
systemctl is-enabled docker   # enabled
```

### 3-4. 방화벽 (22·80·443 만 허용)

서버:
```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 443/udp   # HTTP/3
sudo ufw --force enable
sudo ufw status verbose
```

> ⚠ **docker 가 연 포트는 ufw 규칙을 거치지 않습니다** (docker 공식 문서 "Docker and ufw").
> 그래서 `docker-compose.prod.yml` 에서 `ports:` 를 가진 서비스는 caddy 하나뿐입니다. postgres·redis·api·web 에 `ports:` 를 추가하지 마세요.
> 클라우드 방화벽(보안 그룹)에서도 22·80·443 만 열어 두면 이중으로 막힙니다.

## 4. 첫 배포

### 4-1. 코드 받기

서버:
```bash
sudo mkdir -p /opt/vibesec && sudo chown "$USER:$USER" /opt/vibesec
git clone https://github.com/No1deaHS/VibeSec.git /opt/vibesec
cd /opt/vibesec
```
저장소가 비공개면 읽기 전용 배포 키를 씁니다.
1. 서버에서 `ssh-keygen -t ed25519 -f ~/.ssh/vibesec_deploy -N ""` 로 키를 만듭니다.
2. `cat ~/.ssh/vibesec_deploy.pub` 내용을 GitHub 저장소 Settings → Deploy keys 에 읽기 전용으로 추가합니다.
3. 다음 명령으로 받습니다.
```bash
GIT_SSH_COMMAND="ssh -i ~/.ssh/vibesec_deploy" git clone git@github.com:No1deaHS/VibeSec.git /opt/vibesec
cd /opt/vibesec && git config core.sshCommand "ssh -i ~/.ssh/vibesec_deploy"
```

### 4-2. 운영 환경 변수 (.env.production)

서버 (`/opt/vibesec`):
```bash
cp .env.production.example .env.production
chmod 600 .env.production
# 비밀번호·JWT 비밀 키를 무작위 값으로 채우기 (빈 값일 때만 채움)
sed -i "s/^POSTGRES_PASSWORD=$/POSTGRES_PASSWORD=$(openssl rand -hex 24)/; s/^REDIS_PASSWORD=$/REDIS_PASSWORD=$(openssl rand -hex 24)/; s/^JWT_SECRET=$/JWT_SECRET=$(openssl rand -hex 32)/" .env.production
nano .env.production
```
`nano` 에서 채울 값은 둘입니다. 저장은 `Ctrl+O` → `Enter`, 종료는 `Ctrl+X` 입니다.
- `DOMAIN=<도메인>`
  - `https://` 를 빼고 씁니다 (예: `vibesec.example.com`).
  - 도메인이 없으면 `<서버IP>.sslip.io` (예: `203.0.113.7.sslip.io`) 를 씁니다. sslip.io 는 이 이름을 그 IP 로 풀어 주는 공개 DNS 라, 별도 설정 없이 Let's Encrypt 인증서를 받을 수 있습니다.
- `ANTHROPIC_API_KEY=<키>` (선택)

비밀번호를 한 번 정한 뒤 바꾸면 기존 postgres 데이터에 접속할 수 없습니다. postgres 는 데이터를 처음 만들 때의 비밀번호를 유지하기 때문입니다.

확인 (서버):
```bash
grep -E '^(DOMAIN|POSTGRES_PASSWORD|REDIS_PASSWORD|JWT_SECRET)=' .env.production | sed -E 's/=(.{4}).+/=\1…(설정됨)/'
```

### 4-3. DNS 확인 (도메인을 쓸 때)

도메인의 A 레코드가 서버 IP 를 가리켜야 인증서가 발급됩니다. AAAA(IPv6) 레코드는 두지 않습니다. IPv6 로 들어온 요청은 docker 안에서 모두 같은 IP 로 보여, IP 당 요청 제한이 사용자들끼리 공유됩니다.

서버:
```bash
getent hosts "$(grep '^DOMAIN=' .env.production | cut -d= -f2)"   # 서버 공인 IP 가 나와야 함
curl -s https://api.ipify.org; echo   # 서버 공인 IP
```

### 4-4. 짧은 명령 이름 (dc) 만들기

서버:
```bash
echo "alias dc='docker compose --env-file /opt/vibesec/.env.production -f /opt/vibesec/docker-compose.prod.yml'" >> ~/.bashrc
source ~/.bashrc
```
아래 문서의 `dc` 는 이 별칭입니다.

### 4-5. 빌드하고 띄우기

서버 (`/opt/vibesec`):
```bash
dc up -d --build   # 처음 빌드는 5~10분 (메모리 2GB 서버는 더 걸림)
dc ps              # caddy·web·api·worker·postgres·redis 가 Up, api·web·postgres·redis 는 (healthy)
dc logs caddy | grep -iE "certificate obtained|error"   # "certificate obtained successfully" 가 보이면 HTTPS 준비 완료
```
브라우저에서 `https://<도메인>` 을 엽니다. 이어서 **5. 배포 후 점검**을 진행합니다.

## 5. 배포 후 점검 목록 (끝나는 기준)

### ① 화면 흐름 — 브라우저 `https://<도메인>`

- [ ] 주소창에 자물쇠(유효한 인증서)가 보인다. `http://<도메인>` 으로 열어도 https 로 바뀐다
- [ ] 회원가입 → 로그인
- [ ] 새 스캔에서 **폴더 선택**으로 업로드 → 진행 표시가 실시간으로 바뀐다 (대기 → 분석 → AI 검증 n/전체 → 완료)
- [ ] 새 스캔에서 **zip 파일**로도 한 번 업로드해 완료까지 확인
- [ ] 결과 화면: 점수·심각도 분포·취약점 목록 → 취약점 하나를 눌러 상세(코드·추천 코드 비교)
- [ ] 보고서 다운로드: HTML·SARIF 두 가지가 내려받아진다
- [ ] 새로고침해도 로그인이 유지된다 (Refresh Token 쿠키)

### ② API·Swagger·보안 가이드

PC (PowerShell):
```powershell
$D = "<도메인>"
curl.exe -s -o NUL -w "api   %{http_code}`n" "https://$D/api/v1/rules"
curl.exe -s -o NUL -w "docs  %{http_code}`n" -L "https://$D/docs"
curl.exe -s -o NUL -w "rules %{http_code}`n" "https://$D/rules"
curl.exe -s -o NUL -w "guide %{http_code}`n" "https://$D/rules/VS-SQLI"
curl.exe -sI "https://$D/login" | Select-String "strict-transport-security"   # max-age=31536000
```
- [ ] 네 줄 모두 200
- [ ] HSTS 헤더가 보인다
- [ ] 브라우저에서 `https://<도메인>/docs` 의 Swagger UI 가 열린다
- [ ] 로그인 응답의 `Set-Cookie: vibesec_rt=…` 에 `Secure; HttpOnly; SameSite=Strict` 가 붙어 있다. 개발자 도구 → 네트워크 → `login` 요청에서 확인

### ③ 재부팅 후 자동 복구

서버:
```bash
sudo reboot
```
1~2분 뒤 다시 접속합니다.

서버:
```bash
dc ps   # 6개 모두 Up, api·web·postgres·redis 는 (healthy) — 헬스체크까지 최대 1분 정도 걸림
```
- [ ] 6개 서비스가 모두 다시 떴다
- [ ] ①의 로그인·결과 조회가 그대로 된다 (데이터 유지)

### ④ PostgreSQL·Redis 는 외부에서 접근 불가

PC (PowerShell):
```powershell
foreach ($p in 5432, 6379, 4000, 3000) { Test-NetConnection <서버IP> -Port $p -WarningAction SilentlyContinue | Select-Object RemotePort, TcpTestSucceeded }
```
- [ ] 네 포트 모두 `TcpTestSucceeded : False`

서버:
```bash
sudo ss -tlnp | grep -E ':(5432|6379|4000|3000)\b' || echo "OK: 내부 포트가 호스트에 열려 있지 않음"
dc ps --format "table {{.Service}}\t{{.Ports}}"   # 0.0.0.0:… 은 caddy 의 80·443 만
```

### 추가 점검: 실제 클라이언트 IP·의존성 점검 외부 조회

IP 당 요청 제한이 사용자마다 따로 걸리는지 확인합니다.

PC (PowerShell):
```powershell
Invoke-RestMethod https://api.ipify.org   # 내 PC 의 공인 IP
curl.exe -s -o NUL -H "X-Forwarded-For: 203.0.113.99" "https://$D/api/v1/rules?ipcheck=1"
```

서버:
```bash
dc logs api --since 10m | grep 'ipcheck=1' | grep -o '"remoteAddress":"[^"]*"'
```
- [ ] 내 PC 공인 IP 가 나온다. 203.0.113.99(위조 값)나 172.28.10.x(caddy) 가 나오면 안 된다

워커 컨테이너에서 OSV.dev·npm 조회가 되는지 확인합니다 (DEPENDENCY_CHECK).

서버:
```bash
dc exec worker node -e "Promise.all([fetch('https://api.osv.dev/v1/query',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({package:{name:'lodash',ecosystem:'npm'},version:'4.17.4'})}).then(r=>r.json()).then(j=>'OSV.dev 알려진 취약점 '+(j.vulns||[]).length+'건'),fetch('https://registry.npmjs.org/lodash').then(r=>'npm 레지스트리 '+r.status)]).then(console.log,e=>console.error('조회 실패',e.message))"
```
- [ ] `OSV.dev 알려진 취약점 N건`(N>0) 과 `npm 레지스트리 200` 이 나온다

## 6. 업데이트 배포

서버:
```bash
cd /opt/vibesec
sudo bash deploy/backup.sh   # 배포 전 백업 (마이그레이션이 있을 수 있으므로)
git pull --ff-only
dc up -d --build             # 바뀐 이미지만 다시 빌드하고 컨테이너를 바꿔 끼운다
dc ps
docker image prune -f        # 이전 이미지 정리 (디스크 확보)
```
- 새 마이그레이션은 api 가 시작할 때 자동으로 적용됩니다.
- GitHub App 연동(PR 스캔·코멘트)을 켜려면 업데이트 전에 [GITHUB_APP.md](GITHUB_APP.md) 2~4장대로 `.env.production` 에 GitHub App 값 네 개를 채웁니다. 네 값을 모두 비워 두면 연동만 꺼진 채로 동작합니다 (일부만 채우면 api·worker 가 시작하지 않음).
- `.env.production` 의 `DOMAIN` 을 바꾸면 web 이미지에 주소가 빌드 때 들어가므로 `dc up -d --build` 로 다시 빌드해야 합니다. 다른 값만 바꿨다면 `dc up -d` 로 충분합니다 (바뀐 서비스만 다시 시작).

## 7. 로그 보기

서버:
```bash
dc ps                                   # 상태·헬스체크
dc logs -f --tail=100 api worker        # 실시간 (Ctrl+C 로 빠져나옴)
dc logs --since 1h caddy                # 접속 기록·인증서
dc logs worker --since 1h | grep -iE '"level":(40|50)'   # 경고·오류만
docker stats --no-stream                # 컨테이너별 CPU·메모리
```
컨테이너 로그는 서비스마다 10MB × 3개까지만 남습니다 (디스크가 로그로 차지 않게).

## 8. 롤백 (이전 버전으로 되돌리기)

서버:
```bash
cd /opt/vibesec
git log --oneline -10               # 되돌아갈 커밋 확인
sudo bash deploy/backup.sh          # 되돌리기 전 백업
git checkout <되돌아갈 커밋>
dc up -d --build
dc ps
```
고친 버전이 나오면 다시 최신으로 올립니다.
```bash
git checkout main && git pull --ff-only && dc up -d --build
```
> ⚠ 마이그레이션은 앞으로만 적용됩니다.
> 문제 버전에서 새 테이블·컬럼이 생겼는데 이전 코드가 그 상태로 동작하지 않으면, 코드를 되돌린 뒤 **업데이트 직전 백업으로 DB 를 복구**합니다 (9-3).

## 9. 백업과 복구

### 9-1. 수동 백업

서버:
```bash
sudo bash /opt/vibesec/deploy/backup.sh
sudo ls -lh /var/backups/vibesec
```
`/var/backups/vibesec/vibesec-YYYYMMDD-HHMMSS.dump` 에 저장됩니다 (pg_dump custom 형식, root 만 읽기 가능). 7일이 지난 파일은 실행할 때마다 지워집니다.

### 9-2. 매일 자동 백업 (cron, 새벽 3시 30분)

서버:
```bash
echo '30 3 * * * root bash /opt/vibesec/deploy/backup.sh >> /var/log/vibesec-backup.log 2>&1' | sudo tee /etc/cron.d/vibesec-backup
sudo chmod 644 /etc/cron.d/vibesec-backup
```
다음 날 확인합니다.
```bash
sudo tail -n 5 /var/log/vibesec-backup.log
sudo ls -lh /var/backups/vibesec
```
보관 기간을 바꾸려면 cron 줄의 `bash` 앞에 `KEEP_DAYS=14` 처럼 붙입니다.

> 백업이 서버 디스크에만 있으면 서버와 함께 사라질 수 있습니다. 가끔 PC 로 내려받아 둡니다.
> 서버: `sudo install -m 600 -o "$USER" /var/backups/vibesec/<파일> ~/`
> PC: `scp vibesec:~/<파일> .`

### 9-3. 복구

서버:
```bash
cd /opt/vibesec
sudo ls -1t /var/backups/vibesec | head    # 복구할 파일 고르기
dc stop api worker                          # 복구하는 동안 쓰기 중단
sudo cat /var/backups/vibesec/<파일> | dc exec -T postgres sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists --no-owner'
dc start api worker
dc ps
```
`--clean --if-exists` 는 백업에 있는 테이블을 지우고 백업 내용으로 다시 만듭니다. 복구 전에 지금 상태도 백업해 두면 되돌릴 수 있습니다.

## 10. 내 PC 에서 운영 구성 확인 (Docker Desktop, localhost)

서버에 올리기 전에 같은 구성을 PC 에서 띄워 볼 수 있습니다. `DOMAIN=localhost` 면 Caddy 가 자체 인증서로 `https://localhost` 를 엽니다. 브라우저에 인증서 경고가 나오는데, 로컬 확인이라 정상입니다 ("고급" → "계속").

PC (PowerShell, 저장소 폴더에서):
```powershell
function New-Hex($n) { $b = New-Object byte[] $n; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); -join ($b | ForEach-Object { $_.ToString('x2') }) }
$lines = (Get-Content -Encoding UTF8 .env.production.example) `
  -replace '^DOMAIN=$', 'DOMAIN=localhost' `
  -replace '^HSTS_MAX_AGE=$', 'HSTS_MAX_AGE=0' `
  -replace '^POSTGRES_PASSWORD=$', "POSTGRES_PASSWORD=$(New-Hex 24)" `
  -replace '^REDIS_PASSWORD=$', "REDIS_PASSWORD=$(New-Hex 24)" `
  -replace '^JWT_SECRET=$', "JWT_SECRET=$(New-Hex 32)"
[IO.File]::WriteAllLines("$PWD\.env.localprod", $lines)   # BOM 없는 UTF-8 (git 에 올라가지 않음)
docker compose --env-file .env.localprod -f docker-compose.prod.yml up -d --build
docker compose --env-file .env.localprod -f docker-compose.prod.yml ps
```
- `HSTS_MAX_AGE=0`: 브라우저가 localhost 를 HTTPS 로 고정하지 않게 합니다 (고정되면 `npm run dev` 의 http://localhost:3000 이 열리지 않음).
- 80·443 포트를 다른 프로그램이 쓰고 있으면 먼저 끕니다.
- 개발용 `docker-compose.yml`(postgres·redis)과는 프로젝트 이름이 달라(`vibesec-prod`) 데이터가 섞이지 않습니다.

확인 (PC PowerShell):
```powershell
curl.exe -sk -o NUL -w "api %{http_code}`n" https://localhost/api/v1/rules
curl.exe -sk -o NUL -w "docs %{http_code}`n" -L https://localhost/docs
foreach ($p in 5432, 6379, 4000, 3000) { Test-NetConnection 127.0.0.1 -Port $p -WarningAction SilentlyContinue | Select-Object RemotePort, TcpTestSucceeded }
```
브라우저에서 `https://localhost` 로 5-①의 흐름을 확인합니다.

정리 (PC PowerShell):
```powershell
docker compose --env-file .env.localprod -f docker-compose.prod.yml down      # 데이터(볼륨)는 남김
docker compose --env-file .env.localprod -f docker-compose.prod.yml down -v   # 데이터까지 삭제
```

## 11. 문제 해결

| 증상 | 확인·조치 |
|---|---|
| 인증서가 발급되지 않음 (브라우저 경고·접속 불가) | `dc logs caddy \| grep -i error`. DNS A 레코드가 서버 IP 인지(4-3), 클라우드 방화벽·ufw 에서 80·443 이 열렸는지 확인. 실패를 반복하면 Let's Encrypt 발급 횟수 제한에 걸리니 원인을 고친 뒤 `dc restart caddy`. **`caddy_data` 볼륨은 지우지 않기** (발급받은 인증서) |
| 502 Bad Gateway | `dc ps` 에서 api·web 이 unhealthy 인지 → `dc logs --tail=50 api` (DB 접속·환경 변수 오류가 흔함) |
| api 가 `환경 변수 설정 오류` 로 재시작 반복 | `.env.production` 의 `JWT_SECRET`(32자 이상)·비밀번호 확인 후 `dc up -d` |
| 빌드 중 `Killed` / exit 137 | 메모리 부족 → 3-2 swap 추가 후 다시 `dc up -d --build` |
| 디스크 부족 | `docker system df` → `docker image prune -f && docker builder prune -f` |
| 스캔이 대기 상태에서 안 넘어감 | `dc logs --tail=50 worker`, `dc ps` 에서 redis healthy 확인. 워커는 1분마다 멈춘 스캔을 큐에 다시 넣는다 |
| AI 검증이 안 됨 (UNVERIFIED) | `.env.production` 의 `ANTHROPIC_API_KEY` 확인 후 `dc up -d`. 워커 시작 로그에 `"ai":true` 가 보여야 함 |

## 12. 비밀번호 초기화 (계정 분실)

메일로 비밀번호를 재설정하는 기능이 아직 없습니다. 그래서 아이디(= 가입 이메일)나 비밀번호를 잊은 사용자는 관리자가 임시 비밀번호를 만들어 직접 전달합니다. 로그인 화면에는 "비밀번호를 잊으셨나요? 관리자에게 문의해 주세요"라는 안내만 있습니다.

1. **가입한 이메일을 정확히 받습니다.**
   - 이 도구는 이메일 목록이나 비슷한 이메일을 보여 주지 않습니다. 없는 계정이면 "해당 이메일로 가입한 계정이 없습니다"를 출력하고 종료 코드 1로 끝납니다.
   - 아이디(이메일)를 잊은 사람에게는 쓸 법한 이메일을 하나씩 받아 시도합니다.
   - **본인 확인**: 요청을 그 이메일 주소에서 직접 받는 등, 요청한 사람이 그 이메일의 주인인지 먼저 확인합니다. 남의 계정 비밀번호를 바꿔 달라는 요청일 수 있습니다.
2. 서버에서 실행합니다.
   ```bash
   dc exec api node dist/admin/reset-password.js <사용자이메일>
   ```
   출력 예:
   ```
   비밀번호를 초기화했습니다: <사용자이메일>
   임시 비밀번호 (다시 볼 수 없으니 지금 사용자에게 전달하세요): <임시 비밀번호 24자>
   이 계정의 로그인 유지(Refresh Token) 2개를 폐기했습니다. 이미 발급된 Access Token 은 만료(기본 15분)까지 유효합니다.
   ```
3. 임시 비밀번호를 그 이메일로 답장하는 등 **본인에게만** 전달합니다. 단체 채팅방·공개 게시판에는 올리지 않습니다. 전달한 뒤에는 터미널 화면을 지웁니다(`clear`).

알아 둘 점:
- **바뀌는 것**: 비밀번호(가입과 같은 scrypt 해시로 저장)가 바뀌고, 그 계정의 Refresh Token이 모두 폐기되어 모든 기기의 로그인 유지가 끊깁니다. 이미 받은 Access Token은 최대 15분 동안 유효합니다. 스캔과 결과는 그대로입니다.
- **평문이 남는 곳**: 임시 비밀번호는 이 터미널에 한 번만 출력되고, DB와 컨테이너 로그(`dc logs`)에는 남지 않습니다. `dc exec`의 출력은 컨테이너 로그에 기록되지 않습니다.
- **비밀번호 변경**: 지금은 로그인한 뒤 비밀번호를 바꾸는 화면이 없어, 사용자는 받은 임시 비밀번호를 계속 씁니다(README 향후 과제).
- **종료 코드**: 0 성공 · 1 계정 없음 또는 DB 오류 · 2 사용법 오류(이메일 하나만 넣어야 함)
- **HTTP 노출 없음**: 이 도구는 명령줄 전용입니다. HTTP API로는 열려 있지 않습니다.
- **배포된 버전**: 이 기능을 넣은 버전 이후 이미지에만 있습니다. `Cannot find module …/dist/admin/reset-password.js`가 나오면 6장대로 업데이트 배포를 먼저 합니다.
- **로컬 개발**: `cd backend && npm run reset-password -- <사용자이메일>`를 실행합니다. 루트 `.env`의 `DATABASE_URL`, 즉 개발 DB를 씁니다.
