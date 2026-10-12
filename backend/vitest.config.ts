import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    // 통합 테스트가 같은 테스트 DB·Redis 를 쓰므로 파일 단위로 순차 실행한다.
    fileParallelism: false,
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
});
