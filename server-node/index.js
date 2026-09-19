// Node + Express 연습
// Spring Boot(8080) 앞에 놓는 중간 서버
const express = require('express');
const cors = require('cors');

const app = express();
const PORT = 4000;
const SPRING = 'http://localhost:8080/api/memos';

app.use(cors());
app.use(express.json()); // 이거 빼먹으면 req.body 가 undefined 로 나옴

// 요청 로그 찍는 미들웨어 (미들웨어 개념 처음 써봄)
app.use((req, res, next) => {
  console.log(`[${new Date().toISOString()}] ${req.method} ${req.url}`);
  next();
});

app.get('/health', (req, res) => {
  res.json({ ok: true, from: 'node' });
});

app.get('/memos', async (req, res) => {
  try {
    const r = await fetch(SPRING); // Node 18 부터 fetch 내장
    const data = await r.json();
    res.json(data);
  } catch (e) {
    // TODO: 에러 종류별로 상태코드 나누기
    console.error(e.message);
    res.status(502).json({ error: 'Spring 서버에 연결 못함' });
  }
});

app.get('/memos/:id', async (req, res) => {
  try {
    const r = await fetch(`${SPRING}/${req.params.id}`);
    if (r.status === 404) return res.status(404).json({ error: 'not found' });
    res.json(await r.json());
  } catch (e) {
    res.status(502).json({ error: 'Spring 서버에 연결 못함' });
  }
});

app.post('/memos', async (req, res) => {
  try {
    const r = await fetch(SPRING, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req.body),
    });
    res.status(r.status).json(await r.json());
  } catch (e) {
    res.status(502).json({ error: 'Spring 서버에 연결 못함' });
  }
});

app.delete('/memos/:id', async (req, res) => {
  try {
    const r = await fetch(`${SPRING}/${req.params.id}`, { method: 'DELETE' });
    res.sendStatus(r.status);
  } catch (e) {
    res.status(502).json({ error: 'Spring 서버에 연결 못함' });
  }
});

// 그냥 Node 만으로 하는 실험용 (Spring 없이도 됨)
// app.get('/hello', (req, res) => res.send('hello node'));

app.listen(PORT, () => {
  console.log(`node 서버 켜짐 -> http://localhost:${PORT}`);
});
