import { NextResponse } from 'next/server';

// 상품 리뷰에 붙인 링크의 제목을 미리 보여 준다
export async function POST(req: Request) {
  const { url } = await req.json();
  const res = await fetch(url, { headers: { 'user-agent': 'shop-link-preview' } });
  const html = await res.text();
  const title = html.match(/<title>([^<]*)<\/title>/i)?.[1] ?? url;
  return NextResponse.json({ title });
}
