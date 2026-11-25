"use client";

import { useCallback, useEffect, useState } from "react";
import { Button, Card, ErrorBox, Loading, PageHeader } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { RequireAuth, useApi } from "@/lib/auth";
import { formatDate } from "@/lib/format";
import type { GithubInstallation, GithubStatus } from "@/lib/types";

/** 설치마다 화면에 보여 줄 저장소 수 */
const SHOWN_REPOS = 10;

type ScanOptions = Partial<
  Pick<GithubInstallation, "aiAnalysis" | "dependencyCheck">
>;

const errorMessage = (e: unknown, fallback: string) =>
  e instanceof ApiError ? e.message : fallback;

function Toggle({
  label,
  description,
  checked,
  disabled,
  onChange,
}: {
  label: string;
  description: string;
  checked: boolean;
  disabled: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <label className="flex items-start gap-2 text-sm">
      <input
        type="checkbox"
        className="mt-1"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span>
        <span className="font-medium text-ink">{label}</span>
        <span className="block text-xs leading-5 text-muted">
          {description}
        </span>
      </span>
    </label>
  );
}

function InstallationItem({
  installation,
  onChange,
  onUnlink,
}: {
  installation: GithubInstallation;
  onChange: (patch: ScanOptions) => Promise<void>;
  onUnlink: () => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const run = async (task: () => Promise<void>) => {
    setBusy(true);
    try {
      await task();
    } finally {
      setBusy(false);
    }
  };
  const repos = installation.repositories;

  return (
    <li className="rounded-md border border-line p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="font-medium">
            {installation.account.login}{" "}
            <span className="text-xs font-normal text-muted">
              ({installation.account.type === "Organization" ? "조직" : "개인"}{" "}
              계정)
            </span>
            {installation.suspended ? (
              <span className="ml-2 text-xs text-sev-high">일시 중지됨</span>
            ) : null}
          </p>
          <p className="mt-0.5 text-xs text-muted">
            연결 {formatDate(installation.linkedAt)}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <a
            href={installation.manageUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center rounded-md border border-line bg-surface px-3 py-1.5 text-sm text-ink hover:bg-plane"
          >
            GitHub 에서 저장소 선택 ↗
          </a>
          <Button
            variant="danger"
            disabled={busy}
            onClick={() => {
              const message = `${installation.account.login} 설치의 연결을 해제할까요? 이후 PR 은 스캔하지 않습니다. 지난 스캔 결과는 남습니다.`;
              if (window.confirm(message)) void run(onUnlink);
            }}
          >
            연결 해제
          </Button>
        </div>
      </div>

      <div className="mt-3 text-sm">
        {installation.repositoryError ? (
          <p className="text-sev-high">⚠ {installation.repositoryError}</p>
        ) : repos ? (
          <>
            <p className="text-ink-2">스캔하는 저장소 {repos.total}개</p>
            <ul className="mt-1 flex flex-wrap gap-1.5">
              {repos.items.slice(0, SHOWN_REPOS).map((repo) => (
                <li key={repo.fullName}>
                  <a
                    href={repo.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-block rounded bg-plane px-2 py-0.5 font-mono text-xs text-ink hover:underline"
                  >
                    {repo.fullName}
                    {repo.private ? " 🔒" : ""}
                  </a>
                </li>
              ))}
              {repos.total > SHOWN_REPOS ? (
                <li className="px-1 text-xs text-muted">
                  외 {repos.total - SHOWN_REPOS}개
                </li>
              ) : null}
            </ul>
          </>
        ) : null}
      </div>

      <div className="mt-3 grid gap-2 sm:grid-cols-2">
        <Toggle
          label="AI 검증"
          description="PR 스캔에서 탐지된 후보 코드와 앞뒤 12줄(비밀 값은 가림)을 Anthropic Claude API 로 보내 오탐을 거릅니다."
          checked={installation.aiAnalysis}
          disabled={busy}
          onChange={(value) => void run(() => onChange({ aiAnalysis: value }))}
        />
        <Toggle
          label="의존성 점검"
          description="package.json 의 패키지 이름·버전만 OSV.dev·npm 레지스트리에 조회합니다. 코드는 보내지 않습니다."
          checked={installation.dependencyCheck}
          disabled={busy}
          onChange={(value) =>
            void run(() => onChange({ dependencyCheck: value }))
          }
        />
      </div>
    </li>
  );
}

function GithubSection() {
  const api = useApi();
  const [status, setStatus] = useState<GithubStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [connecting, setConnecting] = useState(false);

  const load = useCallback(
    () =>
      api<GithubStatus>("/github/installations")
        .then(({ data }) => setStatus(data))
        .catch((e) =>
          setError(errorMessage(e, "GitHub 연동 정보를 불러오지 못했습니다")),
        ),
    [api],
  );

  useEffect(() => {
    void load();
  }, [load]);

  async function connect() {
    setConnecting(true);
    setError(null);
    try {
      // state 를 붙인 설치 링크로 이동한다. 설치가 끝나면 GitHub 가 /settings/github/setup 으로 돌려보낸다.
      const { data } = await api<{ installUrl: string }>("/github/link-state", {
        method: "POST",
      });
      window.location.assign(data.installUrl);
    } catch (e) {
      setError(errorMessage(e, "GitHub 연결을 시작하지 못했습니다"));
      setConnecting(false);
    }
  }

  async function update(installationId: number, patch: ScanOptions) {
    setError(null);
    try {
      const { data } = await api<GithubInstallation>(
        `/github/installations/${installationId}`,
        { method: "PATCH", body: patch },
      );
      setStatus((current) =>
        current
          ? {
              ...current,
              installations: current.installations.map((item) =>
                item.installationId === installationId
                  ? { ...item, ...data }
                  : item,
              ),
            }
          : current,
      );
    } catch (e) {
      setError(errorMessage(e, "설정을 저장하지 못했습니다"));
    }
  }

  async function unlink(installationId: number) {
    setError(null);
    try {
      await api(`/github/installations/${installationId}`, {
        method: "DELETE",
      });
      await load();
    } catch (e) {
      setError(errorMessage(e, "연결을 해제하지 못했습니다"));
    }
  }

  return (
    <Card className="p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold">GitHub 연동</h2>
          <p className="mt-1 max-w-2xl text-sm leading-6 text-ink-2">
            저장소에 VibeSec GitHub App 을 설치하면 PR 이 열리거나 커밋이 추가될
            때 <b className="font-medium text-ink">바뀐 파일만</b> 스캔해 결과
            요약을 PR 코멘트로 남깁니다. 결과는 이 계정의 스캔과 저장소 이름의
            프로젝트로 저장되고, 코멘트의 결과 링크는 이 계정으로 로그인해야
            열립니다.
          </p>
        </div>
        {status?.enabled ? (
          <Button onClick={() => void connect()} disabled={connecting}>
            {connecting ? "GitHub 로 이동 중…" : "GitHub 연결"}
          </Button>
        ) : null}
      </div>

      <div className="mt-4 space-y-3">
        <ErrorBox message={error} />
        {!status && !error ? <Loading /> : null}
        {status && !status.enabled ? (
          <p className="rounded-md bg-plane p-3 text-sm text-ink-2">
            이 서버에는 GitHub App 이 설정되지 않았습니다. 운영자는
            docs/GITHUB_APP.md 를 따라 App 을 만들고 서버 설정에 넣어 주세요.
          </p>
        ) : null}
        {status?.enabled && status.installations.length === 0 ? (
          <p className="rounded-md bg-plane p-3 text-sm text-ink-2">
            아직 연결한 설치가 없습니다. <b>GitHub 연결</b>을 눌러 스캔할
            저장소를 고르세요.
          </p>
        ) : null}
        {status?.enabled && status.installations.length > 0 ? (
          <ul className="space-y-3">
            {status.installations.map((installation) => (
              <InstallationItem
                key={installation.installationId}
                installation={installation}
                onChange={(patch) => update(installation.installationId, patch)}
                onUnlink={() => unlink(installation.installationId)}
              />
            ))}
          </ul>
        ) : null}
        {status?.enabled ? (
          <p className="text-xs leading-5 text-muted">
            공개 저장소의 PR 코멘트는 누구나 볼 수 있습니다. 코멘트에는 점수,
            심각도별 개수, 규칙 이름과 파일 위치만 쓰고 코드는 넣지 않습니다.
            포크에서 온 PR 도 코드를 실행하지 않고 정적 분석만 합니다.
          </p>
        ) : null}
      </div>
    </Card>
  );
}

export default function SettingsPage() {
  return (
    <RequireAuth>
      <PageHeader title="설정" />
      <GithubSection />
    </RequireAuth>
  );
}
