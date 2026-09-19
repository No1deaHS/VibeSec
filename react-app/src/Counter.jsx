import { useState } from 'react';

// 튜토리얼에 맨날 나오는 카운터. state 감 잡으려고 만들어봄
export default function Counter() {
  const [count, setCount] = useState(0);

  return (
    <div>
      <h3>카운터 연습</h3>
      <p>{count}</p>
      <button onClick={() => setCount(count + 1)}>+1</button>
      <button onClick={() => setCount(0)}>리셋</button>
      {/* setCount(count + 1) 을 연달아 두 번 쓰면 왜 1만 오르지? -> 함수형 업데이트 setCount(c => c + 1) 공부하기 */}
    </div>
  );
}
