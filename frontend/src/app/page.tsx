import type { Metadata } from "next";
import { LinkButton } from "@/components/ui";

// 제목·설명은 루트 레이아웃의 기본값을 쓴다.
export const metadata: Metadata = { alternates: { canonical: "/" } };

const STEPS = [
  {
    title: "1. 코드 업로드",
    body: "폴더를 선택하거나 코드를 붙여넣으면 즉시 접수되고, 분석은 백그라운드 워커가 처리합니다.",
  },
  {
    title: "2. AST + AI 2단계 점검",
    body: "AST 규칙 16종(OWASP Top 10)이 위험 후보를 넓게 찾고, AI 가 실제 취약 여부를 검증해 오탐을 줄입니다. Supabase RLS·Firebase 보안 규칙·브라우저에 노출된 키처럼 바이브 코딩에서 흔한 설정 실수도 짚습니다.",
  },
  {
    title: "3. 결과 조회와 리팩토링",
    body: "취약 위치를 코드에서 강조하고, 안전한 수정 코드를 원본과 나란히 비교해 바로 적용할 수 있습니다.",
  },
];

export default function Home() {
  return (
    <div className="py-10">
      <section className="max-w-2xl">
        <p className="text-sm font-medium text-accent">
          AI 보조 코딩(바이브 코딩) 보안 점검
        </p>
        <h1 className="mt-2 text-4xl font-semibold tracking-tight">
          빠르게 만든 코드, 배포 전에 안전하게.
        </h1>
        <p className="mt-4 text-ink-2 leading-7">
          Cursor·Copilot 으로 작성한 코드에 숨은 SQL Injection, XSS, 하드코딩된
          API Key 같은 취약점을 찾아내고 안전한 수정 코드를 추천합니다.
        </p>
        <div className="mt-6 flex gap-2">
          <LinkButton href="/scans/new">코드 점검 시작</LinkButton>
          <LinkButton href="/rules" variant="secondary">
            탐지 규칙 보기
          </LinkButton>
          <LinkButton href="/tryout" variant="ghost">
            체험 안내
          </LinkButton>
        </div>
      </section>
      <section className="mt-14 grid gap-4 sm:grid-cols-3">
        {STEPS.map((step) => (
          <div
            key={step.title}
            className="rounded-lg border border-line bg-surface p-5"
          >
            <h2 className="font-semibold">{step.title}</h2>
            <p className="mt-2 text-sm leading-6 text-ink-2">{step.body}</p>
          </div>
        ))}
      </section>
    </div>
  );
}
