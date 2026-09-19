import Link from 'next/link';

// 이건 서버 컴포넌트라 async/await 를 컴포넌트에서 바로 쓸 수 있음 (React 만 쓸 땐 불가능했음)
async function getMemos() {
  // cache: 'no-store' 안 하면 빌드 때 데이터가 굳어버림 (한참 헤맴)
  const res = await fetch('http://localhost:4000/memos', { cache: 'no-store' });
  if (!res.ok) throw new Error('메모 못 불러옴'); // TODO: error.js 만들어서 처리
  return res.json();
}

export default async function Home() {
  const memos = await getMemos();

  return (
    <main>
      <h1>Next.js 메모 목록</h1>
      <ul>
        {memos.map((m) => (
          <li key={m.id}>
            {/* a 태그 대신 Link 쓰면 페이지 전체 새로고침 안 함 */}
            <Link href={`/memo/${m.id}`}>{m.title}</Link>
          </li>
        ))}
      </ul>
    </main>
  );
}
