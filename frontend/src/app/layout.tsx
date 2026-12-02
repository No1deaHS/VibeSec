import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import Link from "next/link";
import { Nav } from "@/components/Nav";
import { AuthProvider } from "@/lib/auth";
import { SITE_URL } from "@/lib/site";
import "./globals.css";

const geistSans = Geist({ variable: "--font-geist-sans", subsets: ["latin"] });
const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  metadataBase: SITE_URL,
  title: {
    default: "VibeSec — AI·바이브 코딩으로 만든 코드의 보안 취약점 점검",
    template: "%s | VibeSec",
  },
  description:
    "Cursor·Copilot·Claude 로 만든 JavaScript·TypeScript 코드에서 SQL Injection·XSS·노출된 API 키·Supabase RLS 미설정을 찾고, 안전한 수정 코드를 추천합니다.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html
      lang="ko"
      className={`${geistSans.variable} ${geistMono.variable} h-full antialiased`}
    >
      <body className="flex min-h-full flex-col">
        <AuthProvider>
          <Nav />
          <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-8">
            {children}
          </main>
          <footer className="flex justify-center gap-4 border-t border-line py-4 text-xs text-muted">
            <Link
              href="/tryout"
              className="font-medium text-accent hover:underline"
            >
              체험 안내
            </Link>
            <Link href="/privacy" className="hover:text-ink">
              데이터 처리 안내
            </Link>
          </footer>
        </AuthProvider>
      </body>
    </html>
  );
}
