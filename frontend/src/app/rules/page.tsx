"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { SeverityBadge } from "@/components/Severity";
import { Card, ErrorBox, Loading, PageHeader } from "@/components/ui";
import { ApiError, apiFetch } from "@/lib/api";
import type { Rule } from "@/lib/types";

export default function RulesPage() {
  const [rules, setRules] = useState<Rule[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<Rule[]>("/rules")
      .then((r) => setRules(r.data))
      .catch((e) =>
        setError(
          e instanceof ApiError ? e.message : "규칙을 불러오지 못했습니다",
        ),
      );
  }, []);

  return (
    <>
      <PageHeader
        title="보안 가이드"
        description="VibeSec 가 탐지하는 12가지 취약점과 OWASP Top 10 (2021) · CWE 매핑"
      />
      <ErrorBox message={error} />
      {!rules ? (
        <Loading />
      ) : (
        <div className="grid gap-3 sm:grid-cols-2">
          {rules.map((rule) => (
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
      )}
    </>
  );
}
