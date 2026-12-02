/** 클립보드에 글을 쓴다. 권한이 막혔거나 API 가 없으면(보안 연결이 아님 등) false */
export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (!navigator.clipboard?.writeText) return false;
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
