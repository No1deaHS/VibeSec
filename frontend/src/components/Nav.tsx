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
      <nav className="mx-auto flex h-14 max-w-6xl items-center gap-6 px-4">
        <Link href="/" className="font-semibold tracking-tight">
          VibeSec
        </Link>
        <ul className="flex gap-1 text-sm">
          {LINKS.map((link) => {
            const active =
              link.href === "/scans"
                ? pathname === "/scans" || /^\/scans\/\d/.test(pathname)
                : pathname.startsWith(link.href);
            return (
              <li key={link.href}>
                <Link
                  href={link.href}
                  className={`rounded-md px-2.5 py-1.5 ${active ? "bg-plane font-medium text-ink" : "text-ink-2 hover:text-ink"}`}
                >
                  {link.label}
                </Link>
              </li>
            );
          })}
        </ul>
        <div className="ml-auto flex items-center gap-2 text-sm">
          {ready && token ? (
            <button
              type="button"
              className="rounded-md px-2.5 py-1.5 text-ink-2 hover:text-ink"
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
                className="rounded-md px-2.5 py-1.5 text-ink-2 hover:text-ink"
              >
                로그인
              </Link>
              <Link
                href="/signup"
                className="rounded-md bg-accent px-3 py-1.5 font-medium text-accent-ink"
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
