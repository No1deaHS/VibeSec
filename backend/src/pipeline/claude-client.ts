import Anthropic from '@anthropic-ai/sdk';
import type { AiCompletionRequest, AiModelClient } from './ai-verifier.js';

export class AiRefusalError extends Error {
  constructor(category: string | null | undefined) {
    super(`모델이 요청을 거절했습니다 (category: ${category ?? 'unknown'})`);
    this.name = 'AiRefusalError';
  }
}

/** 응답마다 받은 토큰 사용량 (출력 토큰에는 thinking 토큰이 포함된다) */
export interface AiUsage {
  inputTokens: number;
  outputTokens: number;
}

/**
 * Claude 호출 구현.
 * - 구조화 출력(output_config.format)으로 JSON 스키마를 강제한다.
 * - 보안 코드 분석은 안전 분류기에 걸릴 수 있어 서버 측 fallback("default")을 켠다.
 * - onUsage: 외부 검증 스크립트가 실제 사용량·비용을 집계할 때 쓴다 (워커는 쓰지 않음).
 */
export class ClaudeModelClient implements AiModelClient {
  private readonly client: Anthropic;

  constructor(
    apiKey: string,
    readonly model: string,
    timeoutMs: number,
    private readonly onUsage?: (usage: AiUsage) => void,
  ) {
    this.client = new Anthropic({ apiKey, timeout: timeoutMs, maxRetries: 1 });
  }

  async complete(request: AiCompletionRequest): Promise<string> {
    const response = await this.client.beta.messages.create({
      model: this.model,
      max_tokens: 8_000,
      betas: ['server-side-fallback-2026-07-01'],
      fallbacks: 'default',
      output_config: {
        effort: 'medium',
        format: { type: 'json_schema', schema: request.schema },
      },
      system: request.system,
      messages: [{ role: 'user', content: request.prompt }],
    });
    this.onUsage?.({ inputTokens: response.usage.input_tokens, outputTokens: response.usage.output_tokens });

    if (response.stop_reason === 'refusal') throw new AiRefusalError(response.stop_details?.category);
    if (response.stop_reason === 'max_tokens') throw new Error('AI 응답이 max_tokens 에서 잘렸습니다');
    const text = response.content.flatMap((block) => (block.type === 'text' ? [block.text] : [])).join('');
    if (!text) throw new Error('AI 응답에 텍스트가 없습니다');
    return text;
  }
}
