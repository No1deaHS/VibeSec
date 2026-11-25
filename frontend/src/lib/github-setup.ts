/**
 * GitHub App 의 Setup URL 로 돌아올 때 붙는 쿼리 해석.
 * GitHub 는 installation_id·setup_action(install | update | request)과, 설치 링크에 붙였던 state 를 돌려준다.
 */
export type SetupParams =
  | { kind: "link"; installationId: number; state: string }
  /** 조직 저장소에 설치를 요청만 한 경우 (조직 소유자 승인 대기) */
  | { kind: "request" }
  /** GitHub 에서 저장소 선택만 바꾸고 돌아온 경우 (state 없음) */
  | { kind: "updated" }
  | { kind: "invalid"; message: string };

const RESTART = '설정 화면의 "GitHub 연결" 버튼으로 다시 시작해 주세요.';

export function parseSetupParams(params: URLSearchParams): SetupParams {
  const action = params.get("setup_action");
  if (action === "request") return { kind: "request" };

  const rawId = params.get("installation_id") ?? "";
  const state = params.get("state") ?? "";
  if (!/^\d{1,15}$/.test(rawId)) {
    return {
      kind: "invalid",
      message: `GitHub 에서 설치 번호를 받지 못했습니다. ${RESTART}`,
    };
  }
  if (!state) {
    return action === "update"
      ? { kind: "updated" }
      : {
          kind: "invalid",
          message: `연결 요청 정보(state)가 없습니다. ${RESTART}`,
        };
  }
  if (state.length < 20 || state.length > 200) {
    return {
      kind: "invalid",
      message: `연결 요청 정보가 올바르지 않습니다. ${RESTART}`,
    };
  }
  return { kind: "link", installationId: Number(rawId), state };
}
