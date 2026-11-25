#!/usr/bin/env bash
# VibeSec PostgreSQL 백업: pg_dump(custom 형식)로 저장하고 KEEP_DAYS 일이 지난 백업은 지운다.
# 사용: sudo bash deploy/backup.sh      (하루 한 번 cron 설정·복구 방법은 docs/DEPLOY.md)
# 환경 변수: BACKUP_DIR (기본 /var/backups/vibesec), KEEP_DAYS (기본 7), ENV_FILE (기본 저장소의 .env.production)
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/vibesec}"
KEEP_DAYS="${KEEP_DAYS:-7}"
ENV_FILE="${ENV_FILE:-$APP_DIR/.env.production}"
COMPOSE=(docker compose --env-file "$ENV_FILE" -f "$APP_DIR/docker-compose.prod.yml")

umask 077 # 백업 파일은 소유자만 읽을 수 있게 (사용자 이메일·코드 원문 포함)
mkdir -p "$BACKUP_DIR"
target="$BACKUP_DIR/vibesec-$(date +%Y%m%d-%H%M%S).dump"
trap 'rm -f "$target.part"' ERR

# 컨테이너 안에서 소켓으로 접속하므로 DB 비밀번호가 필요 없다 (POSTGRES_USER·POSTGRES_DB 는 컨테이너 환경 변수)
"${COMPOSE[@]}" exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom' >"$target.part"
mv "$target.part" "$target"

# 보관 기간이 지난 백업 삭제
find "$BACKUP_DIR" -maxdepth 1 -type f -name 'vibesec-*.dump' -mmin +$((KEEP_DAYS * 24 * 60)) -delete

echo "$(date '+%F %T') 백업 완료: $target ($(du -h "$target" | cut -f1))"
