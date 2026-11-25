# VibeSec 프런트엔드 이미지 (Next.js standalone 출력)
# BACKEND_URL(/api/v1 rewrites 대상)과 NEXT_PUBLIC_SITE_URL(canonical·sitemap·robots 공개 주소)은
# next build 때 결과물에 들어가므로 build args 로 받는다. 값을 바꾸면 이미지를 다시 빌드해야 한다.
# 빌드: docker build --build-arg NEXT_PUBLIC_SITE_URL=https://example.com -t vibesec-web ./frontend

# 1) 의존성 설치
FROM node:24-bookworm-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

# 2) next build (standalone 출력)
FROM node:24-bookworm-slim AS build
WORKDIR /app
ARG BACKEND_URL=http://api:4000
ARG NEXT_PUBLIC_SITE_URL=http://localhost:3000
ENV BACKEND_URL=${BACKEND_URL} \
    NEXT_PUBLIC_SITE_URL=${NEXT_PUBLIC_SITE_URL} \
    NEXT_OUTPUT_STANDALONE=1 \
    NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build

# 3) 실행 이미지: standalone server.js + 정적 파일만, root 가 아닌 node 사용자로 실행
FROM node:24-bookworm-slim AS runtime
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3000
WORKDIR /app
COPY --from=build --chown=node:node /app/.next/standalone ./
COPY --from=build --chown=node:node /app/.next/static ./.next/static
USER node
EXPOSE 3000
CMD ["node", "server.js"]
