import type { Metadata } from "next";

// 로그인한 사용자 본인의 설정 화면이라 검색 결과에 넣지 않는다.
export const metadata: Metadata = {
  title: "설정",
  robots: { index: false, follow: false },
};

export default function SettingsLayout({ children }: LayoutProps<"/settings">) {
  return children;
}
