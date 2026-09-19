import Link from 'next/link';
import { notFound } from 'next/navigation';

// 폴더 이름이 [id] 면 URL 의 /memo/3 에서 3 이 params.id 로 들어옴
export default async function MemoDetail({ params }) {
  const res = await fetch(`http://localhost:4000/memos/${params.id}`, {
    cache: 'no-store',
  });

  if (res.status === 404) notFound(); // 404 페이지 보여줌

  const memo = await res.json();

  return (
    <main>
      <h1>{memo.title}</h1>
      <p>{memo.content}</p>
      <Link href="/">← 목록으로</Link>
    </main>
  );
}
