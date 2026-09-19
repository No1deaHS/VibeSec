import { useEffect, useState } from 'react';
import Counter from './Counter.jsx';

const API = 'http://localhost:4000/memos';

export default function App() {
  const [memos, setMemos] = useState([]);
  const [title, setTitle] = useState('');
  const [content, setContent] = useState('');
  const [loading, setLoading] = useState(true);

  async function load() {
    setLoading(true);
    try {
      const res = await fetch(API);
      setMemos(await res.json());
    } catch (e) {
      console.log('불러오기 실패', e);
      // TODO: 화면에 에러 메시지 보여주기
    }
    setLoading(false);
  }

  // 빈 배열 [] = 처음 한 번만 실행
  useEffect(() => {
    load();
  }, []);

  async function add(e) {
    e.preventDefault(); // 이거 없으면 폼 제출하면서 새로고침됨
    if (!title.trim()) return;
    await fetch(API, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title, content }),
    });
    setTitle('');
    setContent('');
    load();
  }

  async function remove(id) {
    await fetch(`${API}/${id}`, { method: 'DELETE' });
    // 서버에서 다시 받는 대신 state 만 고치는 방법도 있음
    // setMemos(memos.filter((m) => m.id !== id));
    load();
  }

  return (
    <div style={{ maxWidth: 480, margin: '40px auto', fontFamily: 'sans-serif' }}>
      <h1>React 메모장 (연습)</h1>

      <form onSubmit={add}>
        <input
          placeholder="제목"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
        />
        <br />
        <textarea
          placeholder="내용"
          value={content}
          onChange={(e) => setContent(e.target.value)}
        />
        <br />
        <button type="submit">추가</button>
      </form>

      {loading ? <p>로딩중...</p> : null}

      <ul>
        {memos.map((m) => (
          // key 안 넣으면 콘솔에 경고 뜸
          <li key={m.id}>
            <b>{m.title}</b> - {m.content}{' '}
            <button onClick={() => remove(m.id)}>삭제</button>
          </li>
        ))}
      </ul>

      <hr />
      <Counter />
    </div>
  );
}
