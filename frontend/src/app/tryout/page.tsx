import type { Metadata } from "next";
import type { ReactNode } from "react";
import { LinkButton } from "@/components/ui";
import { SITE_URL } from "@/lib/site";
import { CopyCode } from "./CopyCode";
import { SurveyForm } from "./SurveyForm";

// 로그인 없이 보는 체험 안내 (만족도 평가 참여자용). 설문 응답은 저장하지 않는다.
export const metadata: Metadata = {
  title: "체험 안내",
  description:
    "VibeSec 을 15~20분 정도 직접 써 보는 순서와 예제 코드, 만족도 설문을 안내합니다. 로그인 없이 볼 수 있습니다.",
  alternates: { canonical: "/tryout" },
};

const SEVERITY_STRIP = [
  {
    label: "CRITICAL",
    note: "바로 고쳐야 함",
    border: "border-t-sev-critical",
  },
  { label: "HIGH", note: "위험이 큼", border: "border-t-sev-high" },
  { label: "MEDIUM", note: "조건부 위험", border: "border-t-sev-medium" },
  { label: "LOW", note: "개선 권장", border: "border-t-sev-low" },
];

const FEATURES = [
  {
    title: "코드 올리고 바로 점검",
    body: "폴더·파일·zip을 고르거나 코드를 붙여 넣으면 바로 접수되고, 진행 상황이 실시간으로 보입니다. 탐지 규칙 18종으로 점검합니다.",
  },
  {
    title: "AI가 진짜 위험인지 판정",
    body: "정적 분석이 넓게 잡은 후보를 AI(Claude)가 다시 보고 오탐을 거릅니다. 고친 코드를 추천하고, 그 코드를 같은 규칙으로 다시 검사합니다.",
  },
  {
    title: "결과 읽기와 보고서",
    body: "보안 점수, 취약한 줄 하이라이팅, 원래 코드와 추천 코드 비교, 추천 채택·오탐 신고, 프로젝트별 점수 추이, HTML·SARIF 보고서 다운로드.",
  },
  {
    title: "GitHub PR 자동 점검",
    body: "GitHub App을 설치한 저장소에 PR을 올리면 바뀐 파일만 점검해 PR에 결과 코멘트를 남깁니다. 고친 커밋을 올리면 같은 코멘트가 새 점수로 바뀝니다.",
  },
];

const FLOW = [
  { title: "업로드", body: ".gitignore에 있는 파일은 빼고 접수" },
  {
    title: "정적 분석",
    body: "코드 구조(AST)로 입력값이 위험한 곳까지 흐르는지 추적",
  },
  { title: "AI 판정", body: "비밀번호·키 값은 가린 뒤 의심 구간만 전송" },
  { title: "재검사", body: "추천 코드를 원래 자리에 넣고 다시 분석" },
  { title: "결과", body: "점수·하이라이팅·추천·보고서" },
];

const PR_COMMENTS = [
  {
    when: "취약한 코드로 PR을 열었을 때",
    score: 95,
    commit: "a33f1a1",
    counts: [0, 1, 0, 0],
    finding: (
      <>
        <span
          aria-hidden
          className="inline-block size-2 shrink-0 translate-y-px rounded-full bg-sev-high"
        />
        High · SQL Injection (VS-SQLI) —{" "}
        <code className="font-mono text-[0.9em]">src/app.js:4</code>
      </>
    ),
  },
  {
    when: "고친 커밋을 올린 뒤 (edited)",
    score: 100,
    commit: "5a2e5fe",
    counts: [0, 0, 0, 0],
    finding: <>발견된 취약점이 없습니다.</>,
  },
];

const METRICS = [
  {
    item: "탐지 규칙",
    value: "18종",
    note: "OWASP Top 10(2021) 기준. SQL Injection, XSS, 키 노출, Supabase·Firebase 접근 규칙, 의존성 취약 버전 등",
  },
  {
    item: "공개 취약 앱 검증",
    value: "32/32",
    note: "Juice Shop·NodeGoat·DVNA가 스스로 밝힌 취약점을 모두 찾음",
  },
  {
    item: "정확도(Precision)",
    value: "85.7% → 100%",
    note: "정적 분석 단계 → AI 판정 후. 잘못 잡은 경고를 AI가 모두 걸러 냄",
  },
  {
    item: "조회 속도",
    value: "15ms 이내",
    note: "스캔 200개·취약점 2만 건 기준 p95 (서버 내부 처리 시간)",
  },
  { item: "자동 테스트", value: "534개", note: "PR마다 자동 실행" },
];

const TASKS: Array<{ title: string; body: string; optional?: boolean }> = [
  {
    title: "회원가입하고 로그인하기",
    body: "서비스 주소에서 이메일과 비밀번호로 가입합니다.",
  },
  {
    title: "예제 코드로 점검하기",
    body: '새 스캔에서 "코드 붙여넣기"를 고르고, 아래 예제를 그대로 붙여 넣어 점검을 시작하세요. 진행 단계가 바뀌는 것을 지켜봐 주세요.',
  },
  {
    title: "결과 읽어 보기",
    body: "보안 점수와 심각도 분포를 보고, 취약점 하나를 눌러 어느 줄이 왜 위험한지 확인합니다.",
  },
  {
    title: "추천 코드 비교하기",
    body: '원래 코드와 AI가 추천한 코드를 나란히 비교하고, 마음에 들면 "채택", 잘못 잡았다고 생각하면 "오탐 신고"를 눌러 보세요.',
  },
  {
    title: "보고서 내려받기",
    body: "결과 화면에서 HTML 보고서를 내려받아 열어 봅니다.",
  },
  {
    title: "내 코드로 점검하기",
    body: "직접 만든 JavaScript·TypeScript 프로젝트가 있다면 폴더나 zip으로 올려 보세요. 아래 주의사항을 먼저 읽어 주세요.",
    optional: true,
  },
];

/** 체험용 예제: 일부러 취약하게 만든 코드 (화면에 보여 주고 복사만 한다) */
const SAMPLE_CODE = `// 예제: 일부러 취약하게 만든 쇼핑몰 서버 (실제로 실행하지 마세요)
const express = require('express');
const { exec } = require('child_process');
const app = express();

const DB_PASSWORD = 'admin1234!';   // 하드코딩된 비밀번호

app.get('/products', (req, res) => {
  db.query("SELECT * FROM products WHERE name LIKE '%" + req.query.q + "%'",
    (err, rows) => res.json(rows));             // SQL Injection
});

app.get('/preview', (req, res) => {
  res.send('<div>' + req.query.text + '</div>');   // XSS
});

app.post('/thumbnail', (req, res) => {
  exec('convert ' + req.body.file + ' thumb.png'); // 명령어 삽입
  res.json({ ok: true });
});

app.get('/login/callback', (req, res) => {
  res.redirect(req.query.next);                 // 오픈 리다이렉트
});`;

const CAUTIONS = [
  "회사 코드나 진짜 비밀번호·API 키가 든 파일은 올리지 마세요.",
  "AI 검증을 켜면 의심 구간의 코드 조각이 AI(Anthropic)로 전송됩니다. 비밀번호·키 값은 가린 뒤 보내며, 업로드 화면에서 스캔마다 끌 수 있습니다.",
  "올린 코드 원문은 7일 뒤 자동으로 지워지고, 스캔을 직접 삭제할 수도 있습니다.",
  "서버가 해외(AWS 시드니)에 있어 화면이 조금 늦게 뜰 수 있습니다.",
];

function Eyebrow({ children }: { children: ReactNode }) {
  return (
    <p className="font-mono text-xs font-medium tracking-wider text-accent uppercase">
      {children}
    </p>
  );
}

function Section({
  id,
  eyebrow,
  title,
  children,
}: {
  id: string;
  eyebrow: string;
  title: string;
  children: ReactNode;
}) {
  return (
    <section id={id} aria-labelledby={`${id}-title`} className="grid gap-4">
      <div className="grid gap-1.5">
        <Eyebrow>{eyebrow}</Eyebrow>
        <h2
          id={`${id}-title`}
          className="text-2xl font-semibold tracking-tight"
        >
          {title}
        </h2>
      </div>
      {children}
    </section>
  );
}

const CARD = "rounded-lg border border-line bg-surface";

export default function TryoutPage() {
  return (
    <div className="mx-auto grid max-w-3xl gap-14 py-4">
      <header className="grid gap-4">
        <Eyebrow>HS프로젝트학기제 · 팀 No1dea</Eyebrow>
        <h1 className="text-3xl font-semibold tracking-tight sm:text-4xl">
          VibeSec 체험 안내
        </h1>
        <p className="max-w-[62ch] text-lg leading-8 text-ink-2">
          AI 코딩 도구로 만든 코드를 올리면, 보안 취약점을 찾아 정말 위험한지
          AI가 판정하고, 고친 코드까지 추천해 주는 웹 서비스입니다. 15~20분 정도
          직접 써 보시고 만족도를 남겨 주세요.
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <LinkButton href="/">서비스 열기 →</LinkButton>
          <LinkButton href="#survey" variant="secondary">
            만족도 설문으로
          </LinkButton>
        </div>
        <p className="font-mono text-sm text-muted">{SITE_URL.origin}</p>
      </header>

      <Section
        id="why"
        eyebrow="왜 만들었나"
        title="빨리 만든 코드, 아무도 검사하지 않는다"
      >
        <p className="leading-7 text-ink-2">
          Cursor·Copilot 같은 도구로 개발 속도는 빨라졌지만, 사람이 검토하지
          않은 코드에는 SQL Injection, XSS, API 키 노출 같은 문제가 그대로 섞여
          배포됩니다. VibeSec은 이런 코드를 OWASP Top 10 기준으로 점검하고,
          결과를 네 단계 심각도로 보여 줍니다.
        </p>
        <ul
          aria-label="심각도 4단계"
          className={`grid grid-cols-2 overflow-hidden sm:grid-cols-4 ${CARD}`}
        >
          {SEVERITY_STRIP.map((sev) => (
            <li
              key={sev.label}
              className={`grid gap-0.5 border-t-4 px-3 py-2.5 ${sev.border}`}
            >
              <b className="font-mono text-xs tracking-wide">{sev.label}</b>
              <span className="text-sm text-ink-2">{sev.note}</span>
            </li>
          ))}
        </ul>
      </Section>

      <Section id="what" eyebrow="무엇을 하나" title="할 수 있는 일 네 가지">
        <div className="grid gap-3.5 sm:grid-cols-2">
          {FEATURES.map((feature) => (
            <div
              key={feature.title}
              className={`grid content-start gap-1.5 p-5 ${CARD}`}
            >
              <h3 className="font-semibold">{feature.title}</h3>
              <p className="text-sm leading-6 text-ink-2">{feature.body}</p>
            </div>
          ))}
        </div>
      </Section>

      <Section
        id="how"
        eyebrow="어떻게 동작하나"
        title="올린 코드가 결과가 되기까지"
      >
        <ol className="flex flex-wrap gap-2">
          {FLOW.map((step) => (
            <li
              key={step.title}
              className={`grid min-w-0 flex-[1_1_7.5rem] content-start gap-1 p-3 ${CARD}`}
            >
              <b className="text-sm">{step.title}</b>
              <span className="text-xs leading-5 text-ink-2">{step.body}</span>
            </li>
          ))}
        </ol>
      </Section>

      <Section
        id="pr"
        eyebrow="GitHub PR에서는 이렇게 보입니다"
        title="고치면 같은 코멘트가 바뀐다"
      >
        <div className="grid gap-3.5 sm:grid-cols-2">
          {PR_COMMENTS.map((comment) => (
            <div key={comment.commit} className={`overflow-hidden ${CARD}`}>
              <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-2.5 text-sm">
                <b>vibesec-kigyu</b>
                <span className="rounded-full border border-line px-2 text-[11px] text-muted">
                  Bot
                </span>
                <span className="text-ink-2">{comment.when}</span>
              </div>
              <div className="grid gap-3 p-4">
                <p className="text-lg font-semibold">
                  보안 점수 {comment.score}점{" "}
                  <span className="ml-1 font-mono text-xs font-normal text-muted">
                    커밋 {comment.commit}
                  </span>
                </p>
                <div className="overflow-x-auto">
                  <table className="tabular w-full max-w-90 border-collapse text-center text-sm">
                    <thead>
                      <tr>
                        {["Critical", "High", "Medium", "Low"].map((name) => (
                          <th
                            key={name}
                            className="border border-line px-2.5 py-1.5 font-semibold"
                          >
                            {name}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      <tr>
                        {comment.counts.map((count, index) => (
                          <td
                            // biome-ignore lint/suspicious/noArrayIndexKey: 심각도 순서가 고정된 네 칸
                            key={index}
                            className="border border-line px-2.5 py-1.5"
                          >
                            {count}
                          </td>
                        ))}
                      </tr>
                    </tbody>
                  </table>
                </div>
                <p className="flex flex-wrap items-baseline gap-2 text-sm">
                  {comment.finding}
                </p>
              </div>
            </div>
          ))}
        </div>
        <p className="text-xs text-muted">
          실제 운영 서버에서 테스트 저장소에 PR을 열어 받은 코멘트를 옮겨 적은
          것입니다.
        </p>
      </Section>

      <Section
        id="numbers"
        eyebrow="지금까지 확인한 것"
        title="수치로 본 VibeSec"
      >
        <div className="overflow-x-auto">
          <table className="tabular w-full border-collapse text-left text-sm">
            <thead>
              <tr className="text-xs text-ink-2">
                <th className="border-b border-line px-3 py-2.5 font-semibold">
                  항목
                </th>
                <th className="border-b border-line px-3 py-2.5 font-semibold">
                  결과
                </th>
                <th className="border-b border-line px-3 py-2.5 font-semibold">
                  설명
                </th>
              </tr>
            </thead>
            <tbody>
              {METRICS.map((metric) => (
                <tr key={metric.item} className="align-top">
                  <td className="border-b border-line px-3 py-2.5">
                    {metric.item}
                  </td>
                  <td className="border-b border-line px-3 py-2.5 font-bold whitespace-nowrap">
                    {metric.value}
                  </td>
                  <td className="border-b border-line px-3 py-2.5 text-ink-2">
                    {metric.note}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Section>

      <Section id="try" eyebrow="이렇게 써 보세요" title="체험 순서">
        <ol className="grid gap-3">
          {TASKS.map((task, index) => (
            <li
              key={task.title}
              className={`grid grid-cols-[2rem_minmax(0,1fr)] gap-3 px-4 py-3.5 ${CARD}`}
            >
              <span
                aria-hidden
                className="grid size-7 place-items-center rounded-full bg-accent/10 font-mono text-sm font-semibold text-accent"
              >
                {index + 1}
              </span>
              <div className="grid gap-0.5">
                <h3 className="font-semibold">
                  {task.title}
                  {task.optional ? (
                    <span className="ml-1.5 rounded-full border border-line px-2 text-xs font-normal text-muted">
                      선택
                    </span>
                  ) : null}
                </h3>
                <p className="text-sm leading-6 text-ink-2">{task.body}</p>
              </div>
            </li>
          ))}
        </ol>

        <CopyCode code={SAMPLE_CODE} />

        <div className="grid gap-1.5 rounded-lg bg-accent/10 px-4 py-4 text-sm">
          <b>올리기 전에 꼭 읽어 주세요</b>
          <ul className="grid list-disc gap-1 pl-5 leading-6">
            {CAUTIONS.map((caution) => (
              <li key={caution}>{caution}</li>
            ))}
          </ul>
        </div>
      </Section>

      <Section
        id="survey"
        eyebrow="만족도 설문 · 3분"
        title="써 보신 소감을 알려 주세요"
      >
        <p className="text-sm leading-6 text-ink-2">
          아래 항목을 고르고 &quot;응답 만들기&quot;를 누르면 응답이 글로
          정리됩니다. 그 글을 복사해 부탁드린 사람에게 메시지로 보내 주세요. 이
          페이지는 응답을 따로 저장하지 않습니다.
        </p>
        <SurveyForm />
      </Section>

      <footer className="grid gap-1 border-t border-line pt-5 text-xs text-muted">
        <span>
          VibeSec · 팀 No1dea (김인규 · 이경훈 · 김석범) · 지도교수 이수종
        </span>
        <span>HS프로젝트학기제 2026-2학기 · 협성대학교 컴퓨터공학과</span>
      </footer>
    </div>
  );
}
