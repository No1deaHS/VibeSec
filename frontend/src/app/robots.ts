import type { MetadataRoute } from "next";
import { SITE_URL } from "@/lib/site";

// 로그인이 필요한 화면은 크롤링은 막지 않고 noindex 메타로 색인만 뺀다 (막으면 noindex 를 읽지 못한다).
export default function robots(): MetadataRoute.Robots {
  return {
    rules: { userAgent: "*", allow: "/", disallow: "/api/" },
    sitemap: new URL("/sitemap.xml", SITE_URL).href,
  };
}
