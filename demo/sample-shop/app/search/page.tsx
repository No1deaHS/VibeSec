type Props = { searchParams: Promise<{ q?: string }> };

// 검색 결과 화면: 검색어를 굵게 보여 준다
export default async function SearchPage({ searchParams }: Props) {
  const { q = '' } = await searchParams;

  return (
    <main className="mx-auto max-w-3xl p-6">
      <h1 className="text-2xl" dangerouslySetInnerHTML={{ __html: `<b>${q}</b> 검색 결과` }} />
      <p className="mt-4 text-gray-500">상품을 불러오는 중…</p>
    </main>
  );
}
