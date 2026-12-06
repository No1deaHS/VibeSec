// 상품 이미지를 가져와도 되는 호스트 (우리 이미지 서버만)
const IMAGE_HOSTS = new Set(['images.shop-cdn.invalid', 'static.shop-cdn.invalid']);

export function isAllowedImageHost(value: string): boolean {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  return url.protocol === 'https:' && IMAGE_HOSTS.has(url.hostname);
}
