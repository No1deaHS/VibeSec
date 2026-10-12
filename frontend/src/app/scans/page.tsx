"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { SeverityBar } from "@/components/Severity";
import {
  Button,
  Card,
  ErrorBox,
  LinkButton,
  Loading,
  PageHeader,
} from "@/components/ui";
import { ApiError } from "@/lib/api";
import { RequireAuth, useApi } from "@/lib/auth";
import { duration, formatDate, percent, STATUS_LABEL } from "@/lib/format";
import type { Metrics, PageMeta, Scan } from "@/lib/types";

function StatTile({
  label,
  value,
  caption,
}: {
  label: string;
  value: string;
  caption: string;
}) {
  return (
    <Card className="p-4">
      <p className="text-sm text-ink-2">{label}</p>
      <p className="mt-1 text-3xl font-semibold tabular tracking-tight">
        {value}
      </p>
      <p className="mt-1 text-xs text-muted">{caption}</p>
    </Card>
  );
}

function MetricsTiles({ metrics }: { metrics: Metrics }) {
  const { detection, adoption, falsePositive, scans } = metrics;
  return (
    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
      <StatTile
        label="탐지 정확도 (Recall)"
        value={percent(detection.recall, 1)}
        caption={`Precision ${percent(detection.precision, 1)} · 벤치마크 ${detection.cases}건 · ${detection.rulesCovered}종`}
      />
      <StatTile
        label="추천 채택률"
        value={percent(adoption.rate)}
        caption={`채택 ${adoption.accepted} / 유효 추천 ${adoption.eligible} (미응답 ${adoption.pending})`}
      />
      <StatTile
        label="오탐 신고율"
        value={percent(falsePositive.rate)}
        caption={`신고 ${falsePositive.reported} / 표시된 취약점 ${falsePositive.total}`}
      />
      <StatTile
        label="스캔 완료율"
        value={percent(scans.completionRate)}
        caption={`완료 ${scans.completed} · 실패 ${scans.failed} · 평균 ${duration(scans.avgDurationMs)}`}
      />
    </div>
  );
}

function ScansDashboard() {
  const api = useApi();
  const [page, setPage] = useState(1);
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [meta, setMeta] = useState<PageMeta | null>(null);
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    Promise.all([
      api<Scan[]>(`/scans?page=${page}&size=10`, { signal: controller.signal }),
      api<Metrics>("/metrics", { signal: controller.signal }),
    ])
      .then(([list, m]) => {
        setScans(list.data);
        setMeta(list.meta ?? null);
        setMetrics(m.data);
      })
      .catch((e) => {
        if (e instanceof ApiError) setError(e.message);
      });
    return () => controller.abort();
  }, [api, page]);

  const lastPage = meta ? Math.max(1, Math.ceil(meta.total / meta.size)) : 1;

  return (
    <>
      <PageHeader
        title="내 스캔"
        description="업로드한 코드의 보안 점검 결과와 성과 지표"
        actions={<LinkButton href="/scans/new">새 스캔</LinkButton>}
      />
      <ErrorBox message={error} />
      {metrics ? <MetricsTiles metrics={metrics} /> : null}

      <Card className="mt-6 overflow-hidden">
        {!scans ? (
          <Loading />
        ) : scans.length === 0 ? (
          <div className="py-14 text-center">
            <p className="text-ink-2">아직 스캔이 없습니다.</p>
            <div className="mt-4">
              <LinkButton href="/scans/new">첫 코드 점검하기</LinkButton>
            </div>
          </div>
        ) : (
          <table className="w-full text-sm">
            <thead className="border-b border-line text-left text-xs text-ink-2">
              <tr>
                <th className="px-4 py-2.5 font-medium">이름</th>
                <th className="px-4 py-2.5 font-medium">상태</th>
                <th className="px-4 py-2.5 text-right font-medium">점수</th>
                <th className="px-4 py-2.5 font-medium">심각도별 취약점</th>
                <th className="px-4 py-2.5 font-medium">요청 시각</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((scan) => (
                <tr
                  key={scan.id}
                  className="border-b border-line last:border-0 hover:bg-plane"
                >
                  <td className="px-4 py-3">
                    <Link
                      href={`/scans/${scan.id}`}
                      className="font-medium hover:underline"
                    >
                      {scan.name}
                    </Link>
                    <span className="ml-2 text-xs text-muted">
                      파일 {scan.fileCount}개
                    </span>
                  </td>
                  <td className="px-4 py-3 text-ink-2">
                    {STATUS_LABEL[scan.status]}
                  </td>
                  <td className="px-4 py-3 text-right font-semibold tabular">
                    {scan.score ?? "-"}
                  </td>
                  <td className="px-4 py-3">
                    {scan.status === "COMPLETED" ? (
                      <SeverityBar counts={scan.counts} compact />
                    ) : (
                      "-"
                    )}
                  </td>
                  <td className="px-4 py-3 text-ink-2">
                    {formatDate(scan.queuedAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      {meta && meta.total > meta.size ? (
        <div className="mt-4 flex items-center justify-end gap-2 text-sm">
          <Button
            variant="secondary"
            disabled={page <= 1}
            onClick={() => setPage((p) => p - 1)}
          >
            이전
          </Button>
          <span className="tabular text-ink-2">
            {page} / {lastPage}
          </span>
          <Button
            variant="secondary"
            disabled={page >= lastPage}
            onClick={() => setPage((p) => p + 1)}
          >
            다음
          </Button>
        </div>
      ) : null}
    </>
  );
}

export default function ScansPage() {
  return (
    <RequireAuth>
      <ScansDashboard />
    </RequireAuth>
  );
}
