import type { Metadata } from "next";

// 로그인한 사용자 본인의 프로젝트 화면이라 검색 결과에 넣지 않는다.
export const metadata: Metadata = {
  title: "프로젝트",
  robots: { index: false, follow: false },
};

export default function ProjectsLayout({ children }: LayoutProps<"/projects">) {
  return children;
}
