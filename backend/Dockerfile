# VibeSec 백엔드 이미지 — API 와 스캔 워커가 같은 이미지를 쓰고 시작 명령만 다르다.
#   API   : node dist/server.js  (기본값, 시작할 때 마이그레이션 자동 적용)
#   워커  : node dist/worker.js  (docker-compose.prod.yml 의 worker.command)
# 빌드: docker build -t vibesec-backend ./backend

# 1) TypeScript 빌드 (개발 의존성 포함)
FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build

# 2) 운영 의존성만 설치
FROM node:24-bookworm-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

# 3) 실행 이미지: 빌드 결과 + 운영 의존성 + 마이그레이션 SQL, root 가 아닌 node 사용자로 실행
FROM node:24-bookworm-slim AS runtime
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=4000
WORKDIR /app
COPY --from=deps --chown=node:node /app/node_modules ./node_modules
COPY --from=build --chown=node:node /app/dist ./dist
# dist/db/migrate.js 가 ../../migrations 를 읽는다 (= /app/migrations)
COPY --chown=node:node migrations ./migrations
COPY --chown=node:node package.json ./
USER node
EXPOSE 4000
CMD ["node", "dist/server.js"]
