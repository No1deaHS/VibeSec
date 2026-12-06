import { NextResponse } from 'next/server';
import { isAllowedImageHost } from '../../../lib/allowlist';

// 관리자 화면에서 상품 이미지 주소를 넣으면 크기를 확인한다 (우리 이미지 서버만 허용)
export async function POST(req: Request) {
  const { src } = await req.json();
  if (typeof src !== 'string' || !isAllowedImageHost(src)) {
    return NextResponse.json({ error: '허용되지 않은 이미지 주소입니다' }, { status: 400 });
  }
  const res = await fetch(src, { method: 'HEAD' });
  return NextResponse.json({ size: Number(res.headers.get('content-length') ?? 0) });
}
