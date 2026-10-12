"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { Markdown } from "@/components/Markdown";
import { SeverityBadge } from "@/components/Severity";
import { Card, ErrorBox, Loading } from "@/components/ui";
import { ApiError, apiFetch } from "@/lib/api";
import type { RuleDetail } from "@/lib/types";

export default function RulePage() {
  const { ruleCode } = useParams<{ ruleCode: string }>();
  const [rule, setRule] = useState<RuleDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<RuleDetail>(`/rules/${encodeURIComponent(ruleCode)}`)
      .then((r) => setRule(r.data))
      .catch((e) =>
        setError(
          e instanceof ApiError ? e.message : "가이드를 불러오지 못했습니다",
        ),
      );
  }, [ruleCode]);

  if (error) return <ErrorBox message={error} />;
  if (!rule) return <Loading />;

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
