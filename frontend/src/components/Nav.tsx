"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useAuth } from "@/lib/auth";

const LINKS = [
  { href: "/scans", label: "내 스캔" },
  { href: "/projects", label: "프로젝트" },
  { href: "/scans/new", label: "새 스캔" },
  { href: "/rules", label: "보안 가이드" },
  { href: "/settings", label: "설정" },
];

export function Nav() {
  const { token, ready, signOut } = useAuth();
  const pathname = usePathname();
  const router = useRouter();

  return (
    <header className="border-b border-line bg-surface">
      {/* 작은 화면: 1줄 로고 + 로그인 영역, 2줄 메뉴(가로 스크롤). md 이상: 한 줄(h-14) */}
      <nav className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 px-4 pt-2 md:h-14 md:flex-nowrap md:pt-0">
        <Link
          href="/"
          className="order-1 shrink-0 font-semibold tracking-tight whitespace-nowrap"
        >
          VibeSec
        </Link>
        <ul className="order-3 flex w-full gap-1 overflow-x-auto py-2 text-sm [scrollbar-width:none] md:order-2 md:w-auto md:overflow-visible md:py-0 [&::-webkit-scrollbar]:hidden">
          {LINKS.map((link) => {
            const active =
              link.href === "/scans"
                ? pathname === "/scans" || /^\/scans\/\d/.test(pathname)
                : pathname.startsWith(link.href);
            return (
              <li key={link.href} className="shrink-0">
                <Link
                  href={link.href}
                  className={`block rounded-md px-2.5 py-1.5 whitespace-nowrap ${active ? "bg-plane font-medium text-ink" : "text-ink-2 hover:text-ink"}`}
                >
                  {link.label}
                </Link>
              </li>
            );
          })}
        </ul>
        <div className="order-2 ml-auto flex shrink-0 items-center gap-2 text-sm md:order-3">
          {ready && token ? (
            <button
              type="button"
              className="rounded-md px-2.5 py-1.5 whitespace-nowrap text-ink-2 hover:text-ink"
              onClick={async () => {
                await signOut();
                router.push("/login");
              }}
            >
              로그아웃
            </button>
          ) : ready ? (
            <>
              <Link
                href="/login"
                className="rounded-md px-2.5 py-1.5 whitespace-nowrap text-ink-2 hover:text-ink"
              >
                로그인
              </Link>
              <Link
                href="/signup"
                className="rounded-md bg-accent px-3 py-1.5 font-medium whitespace-nowrap text-accent-ink"
              >
                회원가입
              </Link>
            </>
          ) : null}
        </div>
      </nav>
    </header>
  );
}
