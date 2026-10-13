"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { type ChangeEvent, type FormEvent, useEffect, useState } from "react";
import {
  Button,
  Card,
  ErrorBox,
  Field,
  inputClass,
  PageHeader,
} from "@/components/ui";
import { ApiError } from "@/lib/api";
import { RequireAuth, useApi } from "@/lib/auth";
import {
  compactLockfile,
  isPackageLock,
  MAX_LOCKFILE_BYTES,
} from "@/lib/lockfile";
import type { ProjectSummary } from "@/lib/types";
import {
  buildGitignoreRules,
  isCoveredByGitignore,
  isGitIgnored,
  isGitignoreFile,
  isRealEnvFile,
} from "@/lib/upload-filter";
import { type ArchiveEntry, readZip, ZIP_LIMITS, ZipError } from "@/lib/zip";

// 백엔드 제한과 맞춘다 (UPLOAD_MAX_BYTES·UPLOAD_MAX_FILES, 파일당 512KB)
const MAX_TOTAL_BYTES = 5 * 1024 * 1024;
const MAX_FILES = 300;
const MAX_FILE_BYTES = 512 * 1024;
const SKIP_DIRS =
  /(^|\/)(node_modules|\.git|dist|build|\.next|coverage|vendor)\//;
const SUPPORTED =
  /\.(js|jsx|mjs|cjs|ts|tsx|mts|cts|html?|ejs|hbs|handlebars|pug|jade|njk|nunjucks|json|ya?ml|py|rb|go|java|kt|php|properties|toml|ini|cfg|conf|sh|tf|xml|gradle|sql|rules)$|(^|\/)\.env(\.[\w-]+)?$/i;

/** 파일당 크기 한도. package-lock.json 은 브라우저에서 줄여 보내므로 원본이 커도 받는다. */
const maxBytesFor = (path: string) =>
  isPackageLock(path) ? MAX_LOCKFILE_BYTES : MAX_FILE_BYTES;

interface Picked {
  path: string;
  content: string;
}

interface PickSummary {
  /** node_modules·빌드 산출물·미지원 형식·512KB 초과 */
  skipped: number;
  /** zip 안의 ../·절대 경로 항목 (zip slip 시도) */
  unsafe: string[];
  /** .gitignore 로 GitHub 에 올라가지 않는 파일 */
  gitIgnored: number;
  /** .gitignore 에 있어 자동으로 뺀 .env */
  ignoredEnv: string[];
  /** .gitignore 에 없어 GitHub 에 올라가는 .env (점검에 자동 포함) */
  committedEnv: string[];
}

const EMPTY_SUMMARY: PickSummary = {
  skipped: 0,
  unsafe: [],
  gitIgnored: 0,
  ignoredEnv: [],
  committedEnv: [],
};

const listPaths = (paths: string[]) =>
  `${paths.slice(0, 5).join(", ")}${paths.length > 5 ? ` 외 ${paths.length - 5}개` : ""}`;

/** GitHub 에 올라가는지 알 수 없는 .env: 사용자에게 묻고, 기본은 제외한다. */
function EnvQuestion({
  paths,
  include,
  onChange,
}: {
  paths: string[];
  include: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <div className="rounded-md border border-line bg-plane p-4 text-sm">
      <p className="font-medium text-ink">
        ⚠ 실제 비밀번호·키가 담긴 .env 파일이 있습니다:{" "}
        <span className="font-mono text-xs text-ink-2">{listPaths(paths)}</span>
      </p>
      <p className="mt-2 font-semibold text-ink">
        GitHub에도 올라가는 파일인가요?
      </p>
      <p className="mt-1 leading-6 text-ink-2">
        .gitignore 로 제외되어 GitHub에 올라가지 않는 .env 는 비밀번호가 들어
        있는 것이 정상이라 점검할 필요가 없고, 올리면 실제 키를 서비스에 맡기게
        됩니다. GitHub에도 올라가는 파일이라면 유출 위험이 있으니 함께
        점검하세요.
      </p>
      <label className="mt-3 inline-flex items-center gap-2 text-ink">
        <input
          type="checkbox"
          name="includeEnv"
          checked={include}
          onChange={(e) => onChange(e.target.checked)}
        />
        네, GitHub에도 올라가는 파일입니다 — 점검에 포함
      </label>
      {!include ? (
        <p className="mt-1 text-xs text-muted">
          체크하지 않으면 이 파일은 업로드하지 않습니다.
        </p>
      ) : null}
    </div>
  );
}

/** 외부 서비스 사용 선택. 마지막 선택을 이 브라우저에만 기억한다. */
const CHOICE_KEYS = {
  aiAnalysis: "vibesec.aiAnalysis",
  dependencyCheck: "vibesec.dependencyCheck",
} as const;
type Choice = keyof typeof CHOICE_KEYS;

/** 의존성 점검 사용 여부와, 켰을 때 외부(OSV.dev·npm)로 보내는 범위를 알린다. */
function DependencyNotice({
  enabled,
  onChange,
}: {
  enabled: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <div className="rounded-md border border-line bg-plane p-4 text-sm">
      <label className="inline-flex items-center gap-2 font-medium text-ink">
        <input
          type="checkbox"
          name="dependencyCheck"
          checked={enabled}
          onChange={(e) => onChange(e.target.checked)}
        />
        의존성 점검 (권장)
      </label>
      <p className="mt-2 leading-6 text-ink-2">
        package.json 의{" "}
        <b className="font-medium text-ink">패키지 이름·버전만</b> OSV.dev(공개
        취약점 DB)와 npm 레지스트리에 조회해 알려진 취약 버전과, 존재하지 않거나
        갓 올라온(AI 가 지어낸 이름을 노린) 패키지를 찾습니다. 코드는 보내지
        않습니다. package-lock.json 은 설치 버전만 남겨 줄여서 올립니다.
      </p>
    </div>
  );
}

/** AI 검증 사용 여부와, 켰을 때 외부(Anthropic)로 보내는 범위를 업로드 전에 알린다. */
function AiNotice({
  enabled,
  onChange,
}: {
  enabled: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <div className="rounded-md border border-line bg-plane p-4 text-sm">
      <label className="inline-flex items-center gap-2 font-medium text-ink">
        <input
          type="checkbox"
          name="aiAnalysis"
          checked={enabled}
          onChange={(e) => onChange(e.target.checked)}
        />
        AI 검증 사용 (권장)
      </label>
      <p className="mt-2 leading-6 text-ink-2">
        켜면 탐지된 취약점 후보마다{" "}
        <b className="font-medium text-ink">해당 코드와 앞뒤 12줄, 파일 경로</b>
        가 Anthropic(미국)의 Claude API 로 전송되어 실제 위험 여부를 판정하고
        수정 코드를 받습니다. 비밀번호·키 값은 가린 뒤 보내며, Anthropic 은 API
        로 받은 데이터를 기본적으로 모델 학습에 쓰지 않습니다.
      </p>
      <p className="mt-1 leading-6 text-ink-2">
        끄면 코드가 외부로 나가지 않고 AST 규칙 결과만 저장합니다 (오탐
        판정·수정 코드 추천 없음).{" "}
        <Link href="/privacy" className="underline hover:text-ink">
          데이터 처리 안내
        </Link>
      </p>
    </div>
  );
}

/** .gitignore 에 없어 GitHub 에 올라가는 .env: 유출 위험이므로 점검에 포함하고 경고한다. */
function CommittedEnvWarning({ paths }: { paths: string[] }) {
  return (
    <div
      role="alert"
      className="rounded-md border border-sev-high bg-plane p-4 text-sm"
    >
      <p className="font-semibold text-sev-high">
        ⚠ GitHub에 올라가는 .env 파일입니다:{" "}
        <span className="font-mono text-xs">{listPaths(paths)}</span>
      </p>
      <p className="mt-1 leading-6 text-ink-2">
        .gitignore 에 .env 가 없어 커밋하면 실제 비밀번호·키가 그대로
        유출됩니다. 유출 위험을 확인할 수 있도록 점검에 포함했습니다. .gitignore
        에 .env 를 추가하고, 이미 커밋했다면 키를 즉시 교체하세요.
      </p>
    </div>
  );
}

function NewScanForm() {
  const api = useApi();
  const router = useRouter();
  const [mode, setMode] = useState<"files" | "paste">("files");
  const [files, setFiles] = useState<Picked[]>([]);
  const [summary, setSummary] = useState<PickSummary>(EMPTY_SUMMARY);
  const [fileName, setFileName] = useState("snippet.js");
  const [includeEnv, setIncludeEnv] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [projectName, setProjectName] = useState("");
  const [projectNames, setProjectNames] = useState<string[]>([]);
  const [choices, setChoices] = useState<Record<Choice, boolean>>({
    aiAnalysis: true,
    dependencyCheck: true,
  });

  useEffect(() => {
    try {
      setChoices({
        aiAnalysis: localStorage.getItem(CHOICE_KEYS.aiAnalysis) !== "off",
        dependencyCheck:
          localStorage.getItem(CHOICE_KEYS.dependencyCheck) !== "off",
      });
    } catch {
      // 저장소를 쓸 수 없는 환경(사생활 보호 모드 등)이면 기본값(켜짐)
    }
  }, []);

  const changeChoice = (key: Choice, value: boolean) => {
    setChoices((current) => ({ ...current, [key]: value }));
    try {
      localStorage.setItem(CHOICE_KEYS[key], value ? "on" : "off");
    } catch {
      // 기억하지 못해도 이번 업로드에는 반영된다
    }
  };

  // 기존 프로젝트 이름(자동 완성)과 "이 프로젝트 다시 스캔" 링크의 ?project= 값을 불러온다.
  useEffect(() => {
    const fromLink = new URLSearchParams(window.location.search).get("project");
    if (fromLink) setProjectName(fromLink.slice(0, 100));
    api<ProjectSummary[]>("/projects?size=100")
      .then(({ data }) => setProjectNames(data.map((p) => p.name)))
      .catch(() => undefined);
  }, [api]);

  /** 프로젝트 이름이 비어 있으면 선택한 폴더(또는 zip) 이름으로 채운다. */
  const suggestProject = (name: string | undefined) => {
    if (name) setProjectName((current) => current || name.slice(0, 100));
  };

  // GitHub 에 올라가는지 알 수 없는 .env (물어봐야 하는 것)
  const unknownEnv =
    mode === "files"
      ? files
          .map((f) => f.path)
          .filter(
            (path) =>
              isRealEnvFile(path) && !summary.committedEnv.includes(path),
          )
      : isRealEnvFile(fileName.trim())
        ? [fileName.trim()]
        : [];
  const uploadFiles =
    includeEnv || unknownEnv.length === 0
      ? files
      : files.filter((f) => !unknownEnv.includes(f.path));

  /** 폴더·파일 선택과 zip 이 함께 쓰는 걸러 내기: .gitignore·의존성·미지원 형식·512KB 초과 */
  async function pickEntries(
    list: ArchiveEntry[],
    extra: Pick<PickSummary, "skipped" | "unsafe"> = { skipped: 0, unsafe: [] },
  ) {
    // 1) 선택한 폴더 안의 .gitignore 를 먼저 읽는다 (의존성 폴더 안의 것은 제외)
    const rules = buildGitignoreRules(
      await Promise.all(
        list
          .filter(({ path }) => isGitignoreFile(path) && !SKIP_DIRS.test(path))
          .map(async ({ path, text }) => ({ path, content: await text() })),
      ),
    );
    // 2) GitHub 에 올라가지 않는 파일·의존성·미지원 형식을 걸러 낸다
    const picked: Picked[] = [];
    const next: PickSummary = {
      ...EMPTY_SUMMARY,
      ...extra,
      ignoredEnv: [],
      committedEnv: [],
    };
    for (const { path, size, text } of list) {
      if (SKIP_DIRS.test(path)) {
        next.skipped++;
        continue;
      }
      if (isGitIgnored(path, rules)) {
        next.gitIgnored++;
        if (isRealEnvFile(path)) next.ignoredEnv.push(path);
        continue;
      }
      if (!SUPPORTED.test(path) || size > maxBytesFor(path)) {
        if (!isGitignoreFile(path)) next.skipped++;
        continue;
      }
      const content = await text();
      // package-lock.json 은 의존성 점검에 쓰는 설치 버전만 남겨 줄인다 (수 MB → 수 KB)
      picked.push({
        path,
        content: isPackageLock(path)
          ? (compactLockfile(content) ?? content)
          : content,
      });
      if (isRealEnvFile(path) && isCoveredByGitignore(path, rules)) {
        next.committedEnv.push(path);
      }
    }
    setFiles(picked);
    setSummary(next);
    setIncludeEnv(false);
    setError(null);
  }

  async function onPick(event: ChangeEvent<HTMLInputElement>) {
    const list = Array.from(event.target.files ?? []).map((file) => ({
      path: (file.webkitRelativePath || file.name).replace(/\\/g, "/"),
      size: file.size,
      text: () => file.text(),
    }));
    await pickEntries(list);
    // 폴더 선택이면 경로 첫 단계가 폴더 이름이다
    const root = list[0]?.path.split("/");
    if (root && root.length > 1) suggestProject(root[0]);
  }

  async function onPickZip(event: ChangeEvent<HTMLInputElement>) {
    const zip = event.target.files?.[0];
    event.target.value = ""; // 같은 파일을 다시 골라도 onChange 가 오도록
    if (!zip) return;
    if (zip.size > ZIP_LIMITS.maxZipBytes) {
      setError("zip 파일은 20MB 까지 올릴 수 있습니다");
      return;
    }
    try {
      // 점검 대상(지원 형식·512KB 이하)과 .gitignore 만 풀고 나머지는 압축을 풀지 않는다
      const { entries, skipped, unsafe } = await readZip(
        new Uint8Array(await zip.arrayBuffer()),
        (path, size) =>
          !SKIP_DIRS.test(path) &&
          size <= maxBytesFor(path) &&
          (SUPPORTED.test(path) || isGitignoreFile(path)),
      );
      await pickEntries(entries, { skipped, unsafe });
      suggestProject(zip.name.replace(/\.zip$/i, ""));
    } catch (e) {
      setFiles([]);
      setSummary(EMPTY_SUMMARY);
      setError(
        e instanceof ZipError ? e.message : "zip 파일을 읽을 수 없습니다",
      );
    }
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const name = String(form.get("name")).trim();

    if (mode === "paste" && unknownEnv.length > 0 && !includeEnv) {
      setError(
        ".env 파일은 GitHub에도 올라가는 경우에만 점검합니다. 맞다면 아래 확인란을 체크하세요.",
      );
      return;
    }
    const payload =
      mode === "paste"
        ? [
            {
              path: fileName.trim() || "snippet.js",
              content: String(form.get("code")),
            },
          ]
        : uploadFiles;

    if (payload.length === 0 || payload.every((f) => !f.content.trim())) {
      setError("점검할 코드를 선택하거나 붙여넣으세요");
      return;
    }
    if (payload.length > MAX_FILES) {
      setError(
        `파일은 한 번에 최대 ${MAX_FILES}개까지 올릴 수 있습니다 (현재 ${payload.length}개)`,
      );
      return;
    }
    const totalBytes = payload.reduce(
      (sum, f) => sum + new Blob([f.content]).size,
      0,
    );
    if (totalBytes > MAX_TOTAL_BYTES * 0.95) {
      setError("업로드 크기가 5MB 를 넘습니다. 폴더를 나눠서 올려 주세요");
      return;
    }

    setPending(true);
    setError(null);
    try {
      const { data } = await api<{ id: number; status: string }>("/scans", {
        method: "POST",
        body: {
          name: name || "이름 없는 스캔",
          ...(projectName.trim() ? { projectName: projectName.trim() } : {}),
          aiAnalysis: choices.aiAnalysis,
          dependencyCheck: choices.dependencyCheck,
          files: payload,
        },
      });
      router.push(`/scans/${data.id}`);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "업로드에 실패했습니다");
      setPending(false);
    }
  }

  return (
    <>
      <PageHeader
        title="새 스캔"
        description="JS/TS 소스와 HTML·서버 템플릿(EJS·Handlebars·Pug·Nunjucks)은 AST 규칙 16종으로, Supabase 마이그레이션(.sql)·Firebase 보안 규칙(.rules)은 DB 접근 규칙으로, 설정 파일(.env·.json·.yml 등)은 하드코딩 시크릿·브라우저 노출 키로 점검합니다. 점검이 끝나면 원문의 비밀번호·키 값은 가려서 보관하고, 원문은 결과 조회용으로 7일간 보관 후 삭제합니다."
      />
      <Card className="max-w-3xl p-6">
        <form onSubmit={onSubmit} className="space-y-5">
          <Field label="스캔 이름">
            <input
              name="name"
              required
              maxLength={100}
              autoComplete="off"
              placeholder="예: 해커톤 백엔드"
              className={inputClass}
            />
          </Field>
          <Field
            label="프로젝트 (선택)"
            hint="같은 프로젝트 이름으로 올린 스캔끼리 묶여 점수 추이를 볼 수 있습니다"
          >
            <input
              name="projectName"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              maxLength={100}
              autoComplete="off"
              list="project-names"
              placeholder="예: my-shop"
              className={inputClass}
            />
            <datalist id="project-names">
              {projectNames.map((name) => (
                <option key={name} value={name} />
              ))}
            </datalist>
          </Field>

          <div
            role="tablist"
            aria-label="업로드 방식"
            className="inline-flex rounded-md border border-line p-0.5 text-sm"
          >
            {(
              [
                ["files", "폴더·파일 선택"],
                ["paste", "코드 붙여넣기"],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={mode === key}
                onClick={() => {
                  setMode(key);
                  setIncludeEnv(false);
                }}
                className={`rounded px-3 py-1.5 ${mode === key ? "bg-plane font-medium text-ink" : "text-ink-2"}`}
              >
                {label}
              </button>
            ))}
          </div>

          {mode === "files" ? (
            <div className="space-y-3">
              <div className="flex flex-wrap gap-3">
                <label className="cursor-pointer rounded-md border border-dashed border-line px-4 py-6 text-center text-sm text-ink-2 hover:bg-plane">
                  폴더 선택
                  <input
                    type="file"
                    name="folder"
                    multiple
                    className="sr-only"
                    onChange={onPick}
                    {...({ webkitdirectory: "", directory: "" } as Record<
                      string,
                      string
                    >)}
                  />
                </label>
                <label className="cursor-pointer rounded-md border border-dashed border-line px-4 py-6 text-center text-sm text-ink-2 hover:bg-plane">
                  파일 선택
                  <input
                    type="file"
                    name="files"
                    multiple
                    className="sr-only"
                    onChange={onPick}
                  />
                </label>
                <label className="cursor-pointer rounded-md border border-dashed border-line px-4 py-6 text-center text-sm text-ink-2 hover:bg-plane">
                  zip 파일 선택
                  <input
                    type="file"
                    name="zip"
                    accept=".zip,application/zip"
                    className="sr-only"
                    onChange={onPickZip}
                  />
                </label>
              </div>
              <p className="text-xs text-muted">
                폴더나 zip 을 선택하면 .gitignore 를 읽어 GitHub에 올라가지 않는
                파일은 자동으로 제외합니다. zip 은 브라우저에서 풀어 점검할
                파일만 보냅니다.
              </p>
              <p className="text-sm text-ink-2">
                {files.length || summary.gitIgnored
                  ? `분석 대상 ${uploadFiles.length}개`
                  : "선택된 파일 없음"}
                {summary.gitIgnored
                  ? ` · GitHub에 올라가지 않는 파일 ${summary.gitIgnored}개 제외 (.gitignore)`
                  : ""}
                {summary.skipped
                  ? ` · 제외 ${summary.skipped}개 (node_modules·빌드 산출물·미지원 형식·512KB 초과)`
                  : ""}
                {unknownEnv.length && !includeEnv
                  ? ` · .env ${unknownEnv.length}개 제외 (아래 확인)`
                  : ""}
              </p>
              {summary.unsafe.length ? (
                <p role="alert" className="text-sm text-sev-high">
                  ⚠ zip 안에 폴더 밖을 가리키는 위험한 경로가 있어 제외했습니다
                  (zip slip): {listPaths(summary.unsafe)}
                </p>
              ) : null}
              {summary.ignoredEnv.length ? (
                <p className="text-sm text-ink-2">
                  ✓ .env 파일({listPaths(summary.ignoredEnv)})은 .gitignore 에
                  있어 GitHub에 올라가지 않으므로 점검하지 않습니다.
                </p>
              ) : null}
              {uploadFiles.length ? (
                <ul className="max-h-40 overflow-auto rounded-md border border-line bg-plane p-2 font-mono text-xs text-ink-2">
                  {uploadFiles.slice(0, 200).map((f) => (
                    <li key={f.path}>{f.path}</li>
                  ))}
                </ul>
              ) : null}
            </div>
          ) : (
            <div className="space-y-3">
              <Field
                label="파일 이름"
                hint="확장자로 언어를 판단합니다 (.js, .ts, .tsx …)"
              >
                <input
                  name="fileName"
                  value={fileName}
                  onChange={(e) => {
                    setFileName(e.target.value);
                    setIncludeEnv(false);
                  }}
                  maxLength={200}
                  className={inputClass}
                />
              </Field>
              <Field label="코드">
                <textarea
                  name="code"
                  rows={14}
                  spellCheck={false}
                  className={`${inputClass} font-mono text-[13px]`}
                />
              </Field>
            </div>
          )}

          {mode === "files" && summary.committedEnv.length ? (
            <CommittedEnvWarning paths={summary.committedEnv} />
          ) : null}
          {unknownEnv.length ? (
            <EnvQuestion
              paths={unknownEnv}
              include={includeEnv}
              onChange={setIncludeEnv}
            />
          ) : null}

          <AiNotice
            enabled={choices.aiAnalysis}
            onChange={(value) => changeChoice("aiAnalysis", value)}
          />
          <DependencyNotice
            enabled={choices.dependencyCheck}
            onChange={(value) => changeChoice("dependencyCheck", value)}
          />

          <ErrorBox message={error} />
          <Button type="submit" disabled={pending}>
            {pending ? "업로드 중…" : "보안 점검 시작"}
          </Button>
        </form>
      </Card>
    </>
  );
}

export default function NewScanPage() {
  return (
    <RequireAuth>
      <NewScanForm />
    </RequireAuth>
  );
}
