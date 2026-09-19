'use client'; // useState 쓰려면 이게 꼭 있어야 함. 없으면 에러 남

import { useState } from 'react';

// 클라이언트 컴포넌트 vs 서버 컴포넌트 차이 확인용 페이지
export default function About() {
  const [likes, setLikes] = useState(0);

  return (
    <main>
      <h1>소개</h1>
      <p>Next.js 공부하려고 만든 페이지</p>
      <button onClick={() => setLikes(likes + 1)}>좋아요 {likes}</button>
    </main>
  );
}
