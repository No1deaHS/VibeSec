"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ScoreDelta, Sparkline } from "@/components/ScoreTrend";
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
import type { ProjectSummary } from "@/lib/types";

function ProjectList() {
  const api = useApi();
  const [projects, setProjects] = useState<ProjectSummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<ProjectSummary[]>("/projects?size=100")
      .then(({ data }) => setProjects(data))
      .catch((e) =>
        setError(
          e instanceof ApiError ? e.message : "프로젝트를 불러오지 못했습니다",
        ),
      );
  }, [api]);

  return (
    <>
      <PageHeader
        title="프로젝트"
        description="같은 프로젝트 이름으로 올린 스캔을 묶어 보안 점수와 취약점 변화를 보여 줍니다."
        actions={<LinkButton href="/scans/new">새 스캔</LinkButton>}
      />
      <ErrorBox message={error} />
      {!projects && !error ? <Loading /> : null}
      {projects && projects.length === 0 ? (
        <Card className="p-6 text-sm text-ink-2">
          아직 프로젝트가 없습니다. 새 스캔에서 <b>프로젝트 이름</b>을 적어
          올리면 같은 이름의 스캔끼리 묶입니다.
        </Card>
      ) : null}
      {projects && projects.length > 0 ? (
        <ul className="grid gap-3 sm:grid-cols-2">
          {projects.map((project) => (
            <li key={project.id}>
              <Link href={`/projects/${project.id}`} className="block">
                <Card className="p-4 transition hover:border-accent">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <p className="truncate font-medium">{project.name}</p>
                      <p className="mt-0.5 text-xs text-muted">
                        스캔 {project.scanCount}회 · 마지막{" "}
                        {formatDate(project.lastScannedAt)}
                      </p>
                    </div>
                    <Sparkline scores={project.recentScores} />
                  </div>
                  <div className="mt-3 flex items-baseline gap-2">
                    <span className="text-2xl font-semibold tabular">
                      {project.latestScore ?? "-"}
                    </span>
                    <span className="text-sm text-ink-2">
                      {project.latestScore === null
                        ? "완료된 스캔 없음"
                        : `점 · ${scoreGrade(project.latestScore)}`}
                    </span>
                    <ScoreDelta
                      latest={project.latestScore}
                      previous={project.previousScore}
                    />
                  </div>
                </Card>
              </Link>
            </li>
          ))}
        </ul>
      ) : null}
    </>
  );
}

export default function ProjectsPage() {
  return (
    <RequireAuth>
      <ProjectList />
    </RequireAuth>
  );
}
