// 검색엔진에 알리는 공개 주소 (metadataBase·canonical·sitemap·robots). 배포 때 NEXT_PUBLIC_SITE_URL 로 정한다.
import { RULES } from "./rules";

export const SITE_URL = new URL(
  process.env.NEXT_PUBLIC_SITE_URL || "http://localhost:3000",
);

/** 색인을 허용하는 공개 페이지 (sitemap.xml). 로그인이 필요한 화면은 noindex 라 넣지 않는다. */
export const PUBLIC_PATHS = [
  "/",
  "/rules",
  ...RULES.map((rule) => `/rules/${rule.code}`),
  "/privacy",
  "/tryout",
];
