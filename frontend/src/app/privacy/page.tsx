import type { Metadata } from "next";
import { Card, PageHeader } from "@/components/ui";

export const metadata: Metadata = {
  title: "데이터 처리 안내",
  description:
    "VibeSec 이 업로드한 코드와 계정 정보를 어떻게 다루는지 안내합니다.",
  alternates: { canonical: "/privacy" },
};

const SECTIONS: Array<{ title: string; items: string[] }> = [
  {
    title: "저장하는 정보",
    items: [
      "계정: 이메일, 비밀번호(복원할 수 없는 scrypt 해시로만 저장).",
      "로그인 유지: Refresh Token 을 httpOnly 쿠키로 주고, 서버에는 해시만 저장합니다 (기본 14일).",
      "업로드한 코드: 분석이 끝나면 비밀번호·키 값을 가린 원문을 결과 화면의 코드 하이라이팅용으로 7일간 보관한 뒤 자동 삭제합니다.",
      "점검 결과: 취약 구간 코드 조각(최대 15줄, 비밀번호·키 값은 가림)과 판정·추천 코드는 스캔을 삭제할 때까지 보관합니다.",
    ],
  },
  {
    title: "AI 검증을 켰을 때 외부로 보내는 정보",
    items: [
      "탐지된 취약점 후보마다 파일 경로, 규칙 정보, 해당 코드와 앞뒤 12줄을 Anthropic(미국)의 Claude API 로 보내 실제 위험 여부를 판정하고 수정 코드를 받습니다. 스캔당 최대 30건입니다.",
      "보내기 전에 비밀번호·API 키·토큰 값을 가립니다(****). 파일 전체를 보내지는 않습니다.",
      "추천 다시 만들기를 누르면 같은 범위의 코드와 이전 추천, 입력한 수정 방향을 보냅니다.",
      "Anthropic 은 API 로 받은 입력·출력을 기본적으로 모델 학습에 쓰지 않는다고 밝히고 있습니다. 자세한 내용은 Anthropic 개인정보 처리 안내를 확인하세요.",
    ],
  },
  {
    title: "의존성 점검을 켰을 때 외부로 보내는 정보",
    items: [
      "package.json 에 적힌 패키지 이름과 버전(같은 폴더 package-lock.json 의 설치 버전)을 OSV.dev(Google 이 운영하는 공개 취약점 DB)와 npm 레지스트리·다운로드 통계 API 에 조회합니다. 코드는 보내지 않습니다.",
      "사내(private) 패키지 이름도 조회 대상에 포함되므로, 이름이 외부에 알려지면 안 되는 프로젝트는 업로드 화면에서 '의존성 점검'을 끄세요.",
      "package-lock.json 은 브라우저에서 설치 버전만 남겨 줄인 뒤 올립니다.",
    ],
  },
  {
    title: "AI 검증을 껐을 때",
    items: [
      "코드가 외부로 전송되지 않습니다. AST 규칙 결과만 저장하며, AI 오탐 판정·수정 코드 추천·추천 다시 만들기는 쓸 수 없습니다.",
      "업로드 화면의 'AI 검증 사용' 확인란으로 스캔마다 고를 수 있습니다.",
    ],
  },
  {
    title: "삭제",
    items: [
      "스캔을 삭제하면 업로드한 원문과 점검 결과가 즉시 함께 삭제됩니다.",
      "광고·방문 분석용 쿠키나 추적 도구는 쓰지 않습니다.",
    ],
  },
];

export default function PrivacyPage() {
  return (
    <>
      <PageHeader
        title="데이터 처리 안내"
        description="업로드한 코드와 계정 정보를 어떻게 저장하고, 어디로 보내는지 정리했습니다."
      />
      <Card className="max-w-3xl space-y-6 p-6 text-sm leading-6">
        {SECTIONS.map((section) => (
          <section key={section.title}>
            <h2 className="font-semibold text-ink">{section.title}</h2>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-ink-2">
              {section.items.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          </section>
        ))}
        <p className="text-ink-2">
          Anthropic 의 데이터 처리:{" "}
          <a
            href="https://privacy.claude.com/"
            target="_blank"
            rel="noopener noreferrer"
            className="underline"
          >
            privacy.claude.com
          </a>
        </p>
      </Card>
    </>
  );
}
