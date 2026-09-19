# study-memo (풀스택 공부용 프로젝트)

Spring Boot / Node.js / React / Next.js 를 공부하면서 만든 연습용 메모장.
완성도보다 "일단 돌아가게" 가 목표.

## 구조

```
backend-spring/  Spring Boot (8080)  - 메모 CRUD REST API, H2 메모리 DB
server-node/     Node + Express (4000) - Spring API 중간 서버 (프록시 연습)
react-app/       React + Vite (5173)   - 메모 목록/추가/삭제
next-app/        Next.js (3000)        - 서버 컴포넌트로 목록 보기, 동적 라우트
```

흐름: react-app / next-app -> server-node(4000) -> backend-spring(8080)

## 실행 순서 (터미널 4개)

```bash
# 1) Spring Boot  (JDK 17 필요)
cd backend-spring && gradle bootRun

# 2) Node 서버
cd server-node && npm install && npm run dev

# 3) React
cd react-app && npm install && npm run dev

# 4) Next.js
cd next-app && npm install && npm run dev
```

## 학습 로그

- [x] Spring: @RestController, @Entity, JpaRepository 기본
- [x] Node: express 라우팅, fetch 로 다른 서버 호출
- [x] React: useState / useEffect
- [x] Next: 서버 컴포넌트에서 fetch, [id] 동적 라우트
- [ ] TODO: 에러 처리 제대로 하기
- [ ] TODO: Spring 에서 DTO 분리 (지금은 엔티티 그대로 반환함)
- [ ] TODO: 로그인/인증 (Spring Security 는 아직 무서움)
- [ ] TODO: Next 의 Server Action 써보기

## 헷갈렸던 것들

- CORS: 브라우저 -> Spring 직접 호출하면 막힘. 그래서 Node 를 중간에 두거나 @CrossOrigin 을 붙임.
- Next 서버 컴포넌트는 `useState` 못 씀. 상호작용이 필요하면 `"use client"`.
- React 18 StrictMode 때문에 useEffect 가 개발 중에 두 번 실행됨 (버그 아님!).
- Spring 의 H2 는 재시작하면 데이터 날아감.
