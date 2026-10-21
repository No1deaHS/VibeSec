import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Markdown } from "@/components/Markdown";
import { SeverityBadge } from "@/components/Severity";
import { Card } from "@/components/ui";
import { findRule, guideDescription, guideTitle, RULES } from "@/lib/rules";

// 가이드는 규칙 카탈로그로 빌드 때 모두 만든다. 카탈로그에 없는 코드는 404.
export const dynamicParams = false;

export function generateStaticParams() {
  return RULES.map((rule) => ({ ruleCode: rule.code }));
}

export async function generateMetadata({
  params,
}: PageProps<"/rules/[ruleCode]">): Promise<Metadata> {
  const rule = findRule((await params).ruleCode);
  if (!rule) return {};
  return {
    title: guideTitle(rule),
    description: guideDescription(rule),
    alternates: { canonical: `/rules/${rule.code}` },
  };
}

export default async function RulePage({
  params,
}: PageProps<"/rules/[ruleCode]">) {
  const rule = findRule((await params).ruleCode);
  if (!rule) notFound();

  return (
    <>
      <Link href="/rules" className="text-sm text-ink-2 hover:text-ink">
        ← 보안 가이드 목록
      </Link>
      <div className="mt-3 mb-6 flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-semibold tracking-tight">{rule.name}</h1>
        <SeverityBadge severity={rule.severity} />
        <span className="text-sm text-ink-2">
          {rule.code} · OWASP {rule.owasp} {rule.owaspName} · {rule.cwe}
        </span>
      </div>
      <Card className="max-w-3xl p-6">
        <p className="text-sm leading-6 text-ink-2">{rule.description}</p>
        <Markdown source={rule.guideMd} />
      </Card>
    </>
  );
}
