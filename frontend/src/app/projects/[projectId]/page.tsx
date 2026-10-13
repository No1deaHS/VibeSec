"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { ScoreChart, ScoreDelta } from "@/components/ScoreTrend";
import { SeverityBar } from "@/components/Severity";
import {
  Card,
  ErrorBox,
  LinkButton,
  Loading,
  PageHeader,
} from "@/components/ui";
import { ApiError } from "@/lib/api";
import { RequireAuth, useApi } from "@/lib/auth";
import { formatDate, scoreGrade } from "@/lib/format";
import type { ProjectDetail } from "@/lib/types";

function changeText(latest: number, previous: number) {
  if (latest === previous) return "그대로";
  if (previous === 0) return "새로 생김";
  if (latest === 0) return "모두 해결";
  return latest < previous
    ? `${previous - latest}건 줄어듦`
    : `${latest - previous}건 늘어남`;
}

function ProjectView({ projectId }: { projectId: string }) {
  const api = useApi();
  const [project, setProject] = useState<ProjectDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<ProjectDetail>(`/projects/${projectId}`)
      .then(({ data }) => setProject(data))
      .catch((e) =>
        setError(
          e instanceof ApiError ? e.message : "프로젝트를 불러오지 못했습니다",
        ),
      );
  }, [api, projectId]);

  if (error && !project) return <ErrorBox message={error} />;
  if (!project) return <Loading />;

  const latest = project.trend.at(-1);
  const hasPrevious = project.trend.length > 1;
  return (
    <>
      <Link href="/projects" className="text-sm text-ink-2 hover:text-ink">
        ← 프로젝트 목록
      </Link>
      <PageHeader
        title={project.name}
        description={`스캔 ${project.scanCount}회 · 완료 ${project.trend.length}회 · 마지막 ${formatDate(project.lastScannedAt)}`}
        actions={
          <LinkButton
            href={`/scans/new?project=${encodeURIComponent(project.name)}`}
          >
            이 프로젝트 다시 스캔
          </LinkButton>
        }
      />

      {project.trend.length === 0 ? (
        <Card className="p-6 text-sm text-ink-2">
          완료된 스캔이 아직 없습니다. 스캔이 끝나면 점수 추이가 표시됩니다.
        </Card>
      ) : (
        <div className="space-y-4">
          <div className="grid gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
            <Card className="p-4">
              <h2 className="mb-2 text-sm font-semibold">보안 점수 추이</h2>
              <ScoreChart points={project.trend} />
            </Card>
            <Card className="p-4">
              <h2 className="text-sm font-semibold">최근 스캔</h2>
              {latest ? (
                <>
                  <p className="mt-2 flex items-baseline gap-2">
                    <span className="text-3xl font-semibold tabular">
                      {latest.score}
                    </span>
                    <span className="text-sm text-ink-2">
                      점 · {scoreGrade(latest.score)}
                    </span>
                    <ScoreDelta
                      latest={project.latestScore}
                      previous={project.previousScore}
                    />
                  </p>
                  <div className="mt-3">
                    <SeverityBar counts={latest.counts} />
                  </div>
                </>
              ) : null}
            </Card>
          </div>

          <Card className="p-4">
            <h2 className="text-sm font-semibold">
              규칙별 변화 {hasPrevious ? "(직전 스캔 대비)" : ""}
            </h2>
            {project.ruleChanges.length === 0 ? (
              <p className="mt-2 text-sm text-ink-2">
                최근 스캔에 남은 취약점이 없습니다.
              </p>
            ) : (
              <table className="mt-2 w-full text-sm">
                <thead className="text-left text-xs text-muted">
                  <tr>
                    <th className="py-1.5 font-medium">규칙</th>
                    {hasPrevious ? (
                      <th className="py-1.5 text-right font-medium">직전</th>
                    ) : null}
                    <th className="py-1.5 text-right font-medium">최근</th>
                    {hasPrevious ? (
                      <th className="py-1.5 pl-4 font-medium">변화</th>
                    ) : null}
                  </tr>
                </thead>
                <tbody>
                  {project.ruleChanges.map((row) => (
                    <tr key={row.ruleCode} className="border-t border-line">
                      <td className="py-1.5">
                        <Link
                          href={`/rules/${row.ruleCode}`}
                          className="hover:text-accent"
                        >
                          {row.ruleName}
                        </Link>
                        <span className="ml-1.5 text-xs text-muted">
                          {row.ruleCode}
                        </span>
                      </td>
                      {hasPrevious ? (
                        <td className="py-1.5 text-right tabular">
                          {row.previous}
                        </td>
                      ) : null}
                      <td className="py-1.5 text-right tabular">
                        {row.latest}
                      </td>
                      {hasPrevious ? (
                        <td
                          className={`py-1.5 pl-4 ${row.latest < row.previous ? "text-good" : row.latest > row.previous ? "text-sev-high" : "text-ink-2"}`}
                        >
                          {changeText(row.latest, row.previous)}
                        </td>
                      ) : null}
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>

          <Card className="p-4">
            <h2 className="text-sm font-semibold">스캔 기록</h2>
            <ol className="mt-2 divide-y divide-line text-sm">
              {[...project.trend].reverse().map((point) => (
                <li
                  key={point.scanId}
                  className="flex flex-wrap items-center gap-3 py-2"
                >
                  <Link
                    href={`/scans/${point.scanId}`}
                    className="min-w-0 flex-1 truncate hover:text-accent"
                  >
                    {point.name}
                  </Link>
                  <SeverityBar counts={point.counts} compact />
                  <span className="w-14 text-right font-medium tabular">
                    {point.score}점
                  </span>
                  <span className="text-xs text-muted">
                    {formatDate(point.finishedAt)}
                  </span>
                </li>
              ))}
            </ol>
          </Card>
        </div>
      )}
    </>
  );
}

export default function ProjectPage() {
  const { projectId } = useParams<{ projectId: string }>();
  return (
    <RequireAuth>
      <ProjectView projectId={projectId} />
    </RequireAuth>
  );
}
