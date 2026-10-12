"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { CodeViewer } from "@/components/CodeViewer";
import { DiffView } from "@/components/DiffView";
import { SeverityBadge } from "@/components/Severity";
import { Button, Card, ErrorBox, Loading } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { RequireAuth, useApi } from "@/lib/auth";
import { formatDate, VERDICT_LABEL } from "@/lib/format";
import type {
  Adoption,
  FileContent,
  VulnerabilityDetail,
  VulnerabilityStatus,
} from "@/lib/types";

function SuggestionPanel({ vuln }: { vuln: VulnerabilityDetail }) {
  if (vuln.aiVerdict === "UNVERIFIED") {
    return (
      <p className="text-sm text-ink-2">
        AI 검증을 받지 못해 정적 분석 결과만 표시합니다. 아래 보안 가이드를
        참고하세요.
      </p>
    );
  }
  if (!vuln.suggestedCode) {
    return <p className="text-sm text-ink-2">추천 코드가 없습니다.</p>;
  }
  return (
    <div className="space-y-2">
      {vuln.suggestionStatus === "INVALID" ? (
        <p className="text-sm text-sev-high">
          ⚠ 추천 코드가 구문 검증을 통과하지 못했습니다: {vuln.suggestionError}
        </p>
      ) : (
        <p className="text-sm text-ink-2">
          ✓ 구문 검증을 통과한 추천 코드입니다.
        </p>
      )}
      <DiffView original={vuln.codeSnippet} suggested={vuln.suggestedCode} />
    </div>
  );
}

function VulnerabilityView({ vulnId }: { vulnId: string }) {
  const api = useApi();
  const router = useRouter();
  const [vuln, setVuln] = useState<VulnerabilityDetail | null>(null);
  const [file, setFile] = useState<FileContent | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setVuln(null);
    setFile(null);
    api<VulnerabilityDetail>(`/vulnerabilities/${vulnId}`)
      .then(async ({ data }) => {
        if (cancelled) return;
        setVuln(data);
        try {
          const res = await api<FileContent>(
            `/scans/${data.scanId}/files/${data.fileId}`,
          );
          if (!cancelled) setFile(res.data);
        } catch (e) {
          if (!cancelled)
            setFileError(
              e instanceof ApiError ? e.message : "원문을 불러오지 못했습니다",
            );
        }
      })
      .catch((e) => {
        if (!cancelled && e instanceof ApiError) setError(e.message);
      });
    return () => {
      cancelled = true;
    };
  }, [api, vulnId]);

  async function sendFeedback(body: {
    status?: VulnerabilityStatus;
    adoption?: Adoption;
  }) {
    setSaving(true);
    setError(null);
    try {
      const { data } = await api<VulnerabilityDetail>(
        `/vulnerabilities/${vulnId}`,
        { method: "PATCH", body },
      );
      setVuln(data);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "저장하지 못했습니다");
    } finally {
      setSaving(false);
    }
  }

  if (error && !vuln) return <ErrorBox message={error} />;
  if (!vuln) return <Loading />;

  const canAdopt = vuln.suggestionStatus === "VALID";
  return (
    <>
      <Link
        href={`/scans/${vuln.scanId}`}
        className="text-sm text-ink-2 hover:text-ink"
      >
        ← 스캔 결과로
      </Link>
      <div className="mt-3 mb-6 flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-semibold tracking-tight">
          {vuln.rule.name}
        </h1>
        <SeverityBadge severity={vuln.severity} />
        <span className="text-sm text-ink-2">
          {vuln.ruleCode} · OWASP {vuln.rule.owasp} {vuln.rule.owaspName} ·{" "}
          {vuln.rule.cwe}
        </span>
      </div>
      <ErrorBox message={error} />

      <div className="grid gap-4 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <div className="space-y-3">
          <p className="font-mono text-sm text-ink-2">
            {vuln.filePath}:{vuln.startLine}
            {vuln.endLine !== vuln.startLine ? `-${vuln.endLine}` : ""}
          </p>
          {file ? (
            <CodeViewer
              content={file.content}
              highlights={file.highlights}
              activeId={vuln.id}
              onSelect={(id) => router.push(`/vulnerabilities/${id}`)}
            />
          ) : fileError ? (
            <Card className="p-4">
              <p className="text-sm text-ink-2">{fileError}</p>
              <pre className="mt-3 overflow-auto rounded-md bg-plane p-3 font-mono text-[13px]">
                {vuln.codeSnippet}
              </pre>
            </Card>
          ) : (
            <Loading label="코드를 불러오는 중…" />
          )}
        </div>

        <div className="space-y-4">
          <Card className="p-4">
            <h2 className="text-sm font-semibold">탐지 내용</h2>
            <p className="mt-2 text-sm">{vuln.message}</p>
            <p className="mt-2 text-sm text-ink-2">{vuln.rule.description}</p>
          </Card>
          <Card className="p-4">
            <h2 className="text-sm font-semibold">
              {VERDICT_LABEL[vuln.aiVerdict]}
              {vuln.aiModel ? (
                <span className="ml-2 font-normal text-xs text-muted">
                  {vuln.aiModel}
                </span>
              ) : null}
            </h2>
            {vuln.aiExplanation ? (
              <p className="mt-2 text-sm leading-6">{vuln.aiExplanation}</p>
            ) : null}
          </Card>
          <Card className="p-4">
            <h2 className="mb-2 text-sm font-semibold">피드백</h2>
            <p className="text-xs text-muted">
              채택 여부와 오탐 신고는 채택률·정확도 지표에 반영됩니다.
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              <Button
                disabled={!canAdopt || saving}
                variant={vuln.adoption === "ACCEPTED" ? "primary" : "secondary"}
                aria-pressed={vuln.adoption === "ACCEPTED"}
                onClick={() =>
                  sendFeedback({
                    adoption: vuln.adoption === "ACCEPTED" ? null : "ACCEPTED",
                  })
                }
              >
                {vuln.adoption === "ACCEPTED"
                  ? "✓ 추천 채택함"
                  : "추천 코드 채택"}
              </Button>
              <Button
                disabled={!canAdopt || saving}
                variant="secondary"
                aria-pressed={vuln.adoption === "REJECTED"}
                onClick={() =>
                  sendFeedback({
                    adoption: vuln.adoption === "REJECTED" ? null : "REJECTED",
                  })
                }
              >
                {vuln.adoption === "REJECTED" ? "✓ 채택 안 함" : "채택 안 함"}
              </Button>
              <Button
                disabled={saving}
                variant="ghost"
                onClick={() =>
                  sendFeedback({
                    status:
                      vuln.status === "FALSE_POSITIVE"
                        ? "OPEN"
                        : "FALSE_POSITIVE",
                  })
                }
              >
                {vuln.status === "FALSE_POSITIVE"
                  ? "오탐 신고 취소"
                  : "오탐 신고"}
              </Button>
            </div>
            {vuln.feedbackAt ? (
              <p className="mt-2 text-xs text-muted">
                마지막 피드백 {formatDate(vuln.feedbackAt)}
              </p>
            ) : null}
          </Card>
          <Link
            href={`/rules/${vuln.ruleCode}`}
            className="inline-block text-sm font-medium text-accent"
          >
            {vuln.ruleCode} 개선 가이드 보기 →
          </Link>
        </div>
      </div>

      <Card className="mt-6 p-4">
        <h2 className="mb-3 text-sm font-semibold">
          리팩토링 추천 (원본 ↔ 추천)
        </h2>
        <SuggestionPanel vuln={vuln} />
      </Card>
    </>
  );
}

export default function VulnerabilityPage() {
  const { vulnId } = useParams<{ vulnId: string }>();
  return (
    <RequireAuth>
      <VulnerabilityView vulnId={vulnId} />
    </RequireAuth>
  );
}
