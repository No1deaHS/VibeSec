"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState } from "react";
import {
  Card,
  ErrorBox,
  LinkButton,
  Loading,
  PageHeader,
} from "@/components/ui";
import { ApiError } from "@/lib/api";
import { RequireAuth, useApi } from "@/lib/auth";
import { parseSetupParams } from "@/lib/github-setup";
import type { GithubInstallation } from "@/lib/types";

type View =
  | { kind: "pending" }
  | { kind: "done"; installation: GithubInstallation }
  | { kind: "request" }
  | { kind: "updated" }
  | { kind: "error"; message: string };

/**
 * GitHub App 의 Setup URL: 설치를 마치면 GitHub 가 installation_id·state 를 붙여 이 화면으로 보낸다.
 * 로그인한 사용자에 설치를 연결한다 (서버가 state·설치 존재를 확인).
 */
function SetupResult() {
  const api = useApi();
  const searchParams = useSearchParams();
  const started = useRef(false);
  const [view, setView] = useState<View>({ kind: "pending" });

  useEffect(() => {
    // state 는 한 번만 쓸 수 있으므로 개발 모드에서 effect 가 두 번 돌아도 한 번만 요청한다.
    if (started.current) return;
    started.current = true;
    const params = parseSetupParams(
      new URLSearchParams(searchParams.toString()),
    );
    if (params.kind === "link") {
      api<GithubInstallation>("/github/installations", {
        method: "POST",
        body: { installationId: params.installationId, state: params.state },
      })
        .then(({ data }) => setView({ kind: "done", installation: data }))
        .catch((e) =>
          setView({
            kind: "error",
            message:
              e instanceof ApiError ? e.message : "설치를 연결하지 못했습니다",
          }),
        );
    } else if (params.kind === "invalid") {
      setView({ kind: "error", message: params.message });
    } else {
      setView({ kind: params.kind });
    }
  }, [api, searchParams]);

  if (view.kind === "pending") {
    return <Loading label="GitHub 설치를 연결하는 중…" />;
  }
  return (
    <Card className="p-5 text-sm leading-6">
      {view.kind === "done" ? (
        <>
          <p className="font-medium text-ink">
            ✅ {view.installation.account.login} 의 설치를 연결했습니다.
          </p>
          <p className="mt-1 text-ink-2">
            이제 고른 저장소에서 PR 을 열거나 커밋을 추가하면 VibeSec 이 바뀐
            파일을 스캔해 결과 요약을 PR 코멘트로 남깁니다.
          </p>
        </>
      ) : null}
      {view.kind === "request" ? (
        <p className="text-ink-2">
          조직 소유자의 승인을 기다리고 있습니다. 소유자가 설치를 승인한 뒤 설정
          화면에서 <b>GitHub 연결</b>을 다시 눌러 연결하세요.
        </p>
      ) : null}
      {view.kind === "updated" ? (
        <p className="text-ink-2">
          GitHub 에서 저장소 선택을 바꿨습니다. 설정 화면에서 스캔하는 저장소
          목록을 확인하세요.
        </p>
      ) : null}
      {view.kind === "error" ? <ErrorBox message={view.message} /> : null}
      <div className="mt-4">
        <LinkButton href="/settings" variant="secondary">
          설정으로
        </LinkButton>
      </div>
    </Card>
  );
}

export default function GithubSetupPage() {
  return (
    <RequireAuth>
      <PageHeader title="GitHub 연결" />
      <Suspense fallback={<Loading />}>
        <SetupResult />
      </Suspense>
    </RequireAuth>
  );
}
