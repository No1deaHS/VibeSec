"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { SeverityBadge, SeverityBar } from "@/components/Severity";
import { Button, Card, ErrorBox, Loading, PageHeader } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { RequireAuth, useApi, useAuth, useDownload } from "@/lib/auth";
import {
  formatDate,
  STAGES,
  STATUS_LABEL,
  scoreGrade,
  VERDICT_LABEL,
} from "@/lib/format";
import { OWASP_OPTIONS } from "@/lib/owasp";
import { pullRequestBacklink } from "@/lib/pull-request";
import { streamSse } from "@/lib/sse";
import {
  type PageMeta,
  type Scan,
  type ScanFile,
  SEVERITIES,
  type Severity,
  type VulnerabilityItem,
} from "@/lib/types";

type ReportFormat = "html" | "sarif";

function Progress({ scan }: { scan: Scan }) {
  const current = STAGES.findIndex((s) => s.key === scan.stage);
  return (
    <Card className="p-6">
      <p className="font-medium">
        {scan.status === "QUEUED"
          ? "분석 대기 중입니다"
          : "코드를 분석하고 있습니다"}
      </p>
      {scan.errorMessage ? (
        <p className="mt-1 text-sm text-ink-2">{scan.errorMessage}</p>
      ) : null}
      <ol className="mt-4 flex flex-wrap gap-2 text-sm">
        {STAGES.map((stage, index) => {
          const state =
            scan.status === "QUEUED"
              ? "todo"
              : index < current
                ? "done"
                : index === current
                  ? "active"
                  : "todo";
          return (
            <li
              key={stage.key}
              className={`rounded-md border px-3 py-1.5 ${state === "active" ? "border-accent font-medium text-ink" : "border-line text-ink-2"}`}
            >
              {state === "done" ? "✓ " : state === "active" ? "● " : "○ "}
              {stage.label}
            </li>
          );
        })}
      </ol>
      {scan.progress && scan.progress.total > 0 ? (
        <div className="mt-4">
          <p className="text-sm text-ink-2">
            AI 검증 {scan.progress.done} / {scan.progress.total}
          </p>
          <progress
            className="mt-1 h-2 w-full max-w-sm accent-accent"
            value={scan.progress.done}
            max={scan.progress.total}
          />
        </div>
      ) : null}
      <p className="mt-3 text-xs text-muted">
        결과가 준비되면 자동으로 표시됩니다.
      </p>
    </Card>
  );
}

function ScoreCard({ scan }: { scan: Scan }) {
  const score = scan.score ?? 0;
  return (
    <Card className="p-5">
      <p className="text-sm text-ink-2">보안 점수</p>
      <p className="mt-1">
        <span className="text-5xl font-semibold tabular tracking-tight">
          {scan.score ?? "-"}
        </span>
        <span className="ml-1 text-ink-2">/ 100</span>
        <span className="ml-3 text-sm font-medium text-ink-2">
          {scoreGrade(scan.score)}
        </span>
      </p>
      <div className="mt-3 h-1.5 rounded-full bg-line" aria-hidden>
        <div
          className="h-full rounded-full bg-accent"
          style={{ width: `${score}%` }}
        />
      </div>
      <p className="mt-3 text-xs text-muted">
        100 − (치명×10 + 높음×5 + 보통×2 + 낮음×0.5) · AI 오탐 판정·오탐 신고
        제외
      </p>
      {scan.aiEnabled === false ? (
        <p className="mt-2 text-xs text-ink-2">
          AI 검증 없이 점검한 스캔입니다 — 코드가 외부로 전송되지 않았고, 오탐
          판정·수정 코드 추천이 없습니다.
        </p>
      ) : null}
    </Card>
  );
}

function ScanResult({ scan }: { scan: Scan }) {
  const api = useApi();
  const [files, setFiles] = useState<ScanFile[]>([]);
  const [items, setItems] = useState<VulnerabilityItem[] | null>(null);
  const [meta, setMeta] = useState<PageMeta | null>(null);
  const [severities, setSeverities] = useState<Severity[]>([]);
  const [owasp, setOwasp] = useState("");
  const [path, setPath] = useState("");
  const [includeRejected, setIncludeRejected] = useState(false);
  const [page, setPage] = useState(1);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<ScanFile[]>(`/scans/${scan.id}/files`)
      .then((r) => setFiles(r.data))
      .catch(() => undefined);
  }, [api, scan.id]);

  useEffect(() => {
    const query = new URLSearchParams({ page: String(page), size: "50" });
    if (severities.length) query.set("severity", severities.join(","));
    if (owasp) query.set("owasp", owasp);
    if (path) query.set("path", path);
    if (includeRejected) query.set("includeRejected", "true");
    const controller = new AbortController();
    api<VulnerabilityItem[]>(`/scans/${scan.id}/vulnerabilities?${query}`, {
      signal: controller.signal,
    })
      .then((r) => {
        setItems(r.data);
        setMeta(r.meta ?? null);
        setError(null);
      })
      .catch((e) => {
        if (e instanceof ApiError) setError(e.message);
      });
    return () => controller.abort();
  }, [api, scan.id, severities, owasp, path, includeRejected, page]);

  const toggleSeverity = (s: Severity) => {
    setPage(1);
    setSeverities((prev) =>
      prev.includes(s) ? prev.filter((x) => x !== s) : [...prev, s],
    );
  };

  return (
    <>
      <div className="grid gap-4 md:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
        <ScoreCard scan={scan} />
        <Card className="p-5">
          <p className="mb-6 text-sm text-ink-2">심각도별 미해결 취약점</p>
          <SeverityBar counts={scan.counts} />
        </Card>
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-[260px_minmax(0,1fr)]">
        <Card className="h-fit p-3">
          <p className="px-2 pb-2 text-sm font-medium">파일 {files.length}개</p>
          <ul className="max-h-[520px] space-y-0.5 overflow-auto text-sm">
            <li>
              <button
                type="button"
                onClick={() => {
                  setPath("");
                  setPage(1);
                }}
                className={`w-full rounded px-2 py-1 text-left ${path === "" ? "bg-plane font-medium" : "text-ink-2 hover:bg-plane"}`}
              >
                전체
              </button>
            </li>
            {files.map((file) => (
              <li key={file.id}>
                <button
                  type="button"
                  disabled={file.status === "SKIPPED"}
                  title={file.skipReason ?? file.path}
                  onClick={() => {
                    setPath(file.path);
                    setPage(1);
                  }}
                  className={`flex w-full items-center justify-between gap-2 rounded px-2 py-1 text-left font-mono text-xs ${path === file.path ? "bg-plane font-semibold text-ink" : "text-ink-2 hover:bg-plane"} disabled:cursor-default disabled:opacity-50 disabled:hover:bg-transparent`}
                >
                  <span className="truncate">{file.path}</span>
                  <span className="shrink-0 tabular">
                    {file.status === "SKIPPED"
                      ? "제외"
                      : file.vulnerabilityCount}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </Card>

        <div>
          <div className="mb-3 flex flex-wrap items-center gap-2 text-sm">
            {SEVERITIES.map((s) => (
              <button
                key={s}
                type="button"
                aria-pressed={severities.includes(s)}
                onClick={() => toggleSeverity(s)}
                className={`rounded-md border px-2.5 py-1 ${severities.includes(s) ? "border-accent bg-surface font-medium" : "border-line bg-surface text-ink-2"}`}
              >
                <SeverityBadge severity={s} />
              </button>
            ))}
            <select
              aria-label="OWASP 분류"
              value={owasp}
              onChange={(e) => {
                setOwasp(e.target.value);
                setPage(1);
              }}
              className="rounded-md border border-line bg-surface px-2 py-1 text-ink"
            >
              <option value="">OWASP 전체</option>
              {OWASP_OPTIONS.map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
            <label className="ml-auto inline-flex items-center gap-1.5 text-ink-2">
              <input
                type="checkbox"
                checked={includeRejected}
                onChange={(e) => {
                  setIncludeRejected(e.target.checked);
                  setPage(1);
                }}
              />
              AI 오탐 판정 포함
            </label>
          </div>

          <ErrorBox message={error} />
          <Card className="overflow-hidden">
            {!items ? (
              <Loading />
            ) : items.length === 0 ? (
              <p className="py-12 text-center text-sm text-ink-2">
                조건에 맞는 취약점이 없습니다.
              </p>
            ) : (
              <ul>
                {items.map((v) => (
                  <li key={v.id} className="border-b border-line last:border-0">
                    <Link
                      href={`/vulnerabilities/${v.id}`}
                      className="block px-4 py-3 hover:bg-plane"
                    >
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                        <SeverityBadge severity={v.severity} />
                        <span className="font-medium">{v.ruleName}</span>
                        <span className="text-xs text-muted">
                          {v.ruleCode} · OWASP {v.owasp} · {v.cwe}
                        </span>
                        <span className="ml-auto text-xs text-ink-2">
                          {VERDICT_LABEL[v.aiVerdict]}
                          {v.status === "FALSE_POSITIVE"
                            ? " · 오탐 신고됨"
                            : ""}
                          {v.adoption === "ACCEPTED" ? " · 추천 채택" : ""}
                        </span>
                      </div>
                      <p className="mt-1 font-mono text-xs text-ink-2">
                        {v.filePath}:{v.startLine}
                      </p>
                      <p className="mt-1 text-sm text-ink-2">{v.message}</p>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Card>
          {meta && meta.total > meta.size ? (
            <div className="mt-3 flex justify-end gap-2">
              <Button
                variant="secondary"
                disabled={page <= 1}
                onClick={() => setPage((p) => p - 1)}
              >
                이전
              </Button>
              <Button
                variant="secondary"
                disabled={page * meta.size >= meta.total}
                onClick={() => setPage((p) => p + 1)}
              >
                다음
              </Button>
            </div>
          ) : null}
        </div>
      </div>
    </>
  );
}

function ScanDetail({ scanId }: { scanId: string }) {
  const api = useApi();
  const download = useDownload();
  const { token } = useAuth();
  const router = useRouter();
  const [scan, setScan] = useState<Scan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState<ReportFormat | null>(null);

  // QUEUED/RUNNING 동안은 SSE 로 진행 상황을 받는다. SSE 가 안 되는 환경이면 1.5초 폴링으로 대체한다.
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let cancelled = false;
    const controller = new AbortController();
    const active = (s: Scan) => s.status === "QUEUED" || s.status === "RUNNING";

    const load = async (): Promise<Scan | null> => {
      try {
        const { data } = await api<Scan>(`/scans/${scanId}`);
        if (!cancelled) setScan(data);
        return data;
      } catch (e) {
        if (!cancelled && e instanceof ApiError) setError(e.message);
        return null;
      }
    };
    const poll = async () => {
      const data = await load();
      if (!cancelled && data && active(data)) timer = setTimeout(poll, 1500);
    };
    const subscribe = async () => {
      let last: Scan | null = null;
      try {
        await streamSse(
          `/scans/${scanId}/events`,
          token,
          (event) => {
            if (event.event === "status") {
              last = JSON.parse(event.data) as Scan;
              setScan(last);
            } else if (event.event === "deleted") {
              setError("스캔이 삭제되었습니다");
            }
          },
          controller.signal,
        );
        // 서버가 연결을 닫았는데(연결 시간 제한 등) 아직 진행 중이면 다시 구독한다.
        if (!cancelled && last && active(last)) void subscribe();
      } catch {
        if (!cancelled) void poll();
      }
    };

    void load().then((data) => {
      if (!cancelled && data && active(data)) void subscribe();
    });
    return () => {
      cancelled = true;
      controller.abort();
      clearTimeout(timer);
    };
  }, [api, scanId, token]);

  async function onDownload(format: ReportFormat) {
    setDownloading(format);
    setError(null);
    try {
      await download(
        `/scans/${scanId}/report?format=${format}`,
        `vibesec-scan-${scanId}.${format}`,
      );
    } catch (e) {
      if (e instanceof ApiError) setError(e.message);
    } finally {
      setDownloading(null);
    }
  }

  async function onDelete() {
    if (!window.confirm("이 스캔과 업로드한 코드를 삭제할까요?")) return;
    try {
      await api(`/scans/${scanId}`, { method: "DELETE" });
      router.push("/scans");
    } catch (e) {
      if (e instanceof ApiError) setError(e.message);
    }
  }

  if (error && !scan) return <ErrorBox message={error} />;
  if (!scan) return <Loading />;
  const backlink = pullRequestBacklink(scan.pullRequest);

  return (
    <>
      {backlink ? (
        <div className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-line bg-surface px-3 py-2 text-sm">
          <span className="font-medium">{backlink.label}</span>
          {/* PR 코멘트 링크로 같은 탭에서 넘어온 흐름이라 같은 탭으로 돌아간다 (뒤로 가기와 같은 동작) */}
          <a href={backlink.href} className="text-accent hover:underline">
            ← PR 로 돌아가기
          </a>
        </div>
      ) : null}
      {scan.project ? (
        <Link
          href={`/projects/${scan.project.id}`}
          className="text-sm text-ink-2 hover:text-ink"
        >
          프로젝트 {scan.project.name} · 점수 추이 보기 →
        </Link>
      ) : null}
      <PageHeader
        title={scan.name}
        description={`${STATUS_LABEL[scan.status]} · 파일 ${scan.fileCount}개 · 요청 ${formatDate(scan.queuedAt)}${scan.finishedAt ? ` · 완료 ${formatDate(scan.finishedAt)}` : ""}`}
        actions={
          <>
            {scan.status === "COMPLETED" ? (
              <>
                <Button
                  variant="secondary"
                  disabled={downloading !== null}
                  onClick={() => onDownload("html")}
                  title="요약·취약점 상세·추천 코드를 담은 HTML 보고서 (브라우저 인쇄로 PDF 저장 가능)"
                >
                  {downloading === "html" ? "만드는 중…" : "HTML 보고서"}
                </Button>
                <Button
                  variant="secondary"
                  disabled={downloading !== null}
                  onClick={() => onDownload("sarif")}
                  title="GitHub Code Scanning·VS Code SARIF Viewer 용 SARIF 2.1.0 파일"
                >
                  {downloading === "sarif" ? "만드는 중…" : "SARIF"}
                </Button>
              </>
            ) : null}
            <Button variant="danger" onClick={onDelete}>
              삭제
            </Button>
          </>
        }
      />
      <ErrorBox message={error} />
      {scan.status === "COMPLETED" ? (
        <ScanResult scan={scan} />
      ) : scan.status === "FAILED" ? (
        <Card className="p-6">
          <p className="font-medium">분석에 실패했습니다</p>
          <p className="mt-1 text-sm text-ink-2">
            {scan.errorMessage ?? "알 수 없는 오류"}
          </p>
        </Card>
      ) : (
        <Progress scan={scan} />
      )}
    </>
  );
}

export default function ScanPage() {
  const { scanId } = useParams<{ scanId: string }>();
  return (
    <RequireAuth>
      <ScanDetail scanId={scanId} />
    </RequireAuth>
  );
}
