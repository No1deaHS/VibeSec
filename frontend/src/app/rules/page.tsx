import type { Metadata } from "next";
import Link from "next/link";
import { SeverityBadge } from "@/components/Severity";
import { Card, PageHeader } from "@/components/ui";
import { RULES } from "@/lib/rules";

// 규칙 카탈로그로 빌드 때 HTML 을 만든다 (검색엔진이 목록과 설명을 바로 읽는다).
export const metadata: Metadata = {
  title: `JavaScript·TypeScript 보안 취약점 가이드 ${RULES.length}종 (OWASP Top 10)`,
  description: `SQL Injection·XSS·SSRF·JWT·Supabase RLS 등 ${RULES.length}가지 취약점의 위험 시나리오, 취약한 코드와 안전한 코드, 체크리스트를 정리했습니다.`,
  alternates: { canonical: "/rules" },
};

export default function RulesPage() {
  return (
    <>
      <PageHeader
        title="보안 가이드"
        description={`VibeSec 가 탐지하는 ${RULES.length}가지 취약점과 OWASP Top 10 (2021) · CWE 매핑`}
      />
      <div className="grid gap-3 sm:grid-cols-2">
        {RULES.map((rule) => (
          <Link key={rule.code} href={`/rules/${rule.code}`}>
            <Card className="h-full p-4 transition hover:border-accent">
              <div className="flex items-center justify-between gap-2">
                <h2 className="font-semibold">{rule.name}</h2>
                <SeverityBadge severity={rule.severity} />
              </div>
              <p className="mt-1 text-xs text-muted">
                {rule.code} · OWASP {rule.owasp} {rule.owaspName} · {rule.cwe}
              </p>
              <p className="mt-2 text-sm leading-6 text-ink-2">
                {rule.description}
              </p>
            </Card>
          </Link>
        ))}
      </div>
    </>
  );
}
