const crypto = require('crypto');
const express = require('express');
const { pool } = require('../../lib/db');

const router = express.Router();

// 진열 중인 상품 목록. 목록이 바뀌었는지만 알면 되므로 짧은 해시로 ETag 를 만든다 (보안 용도 아님)
router.get('/', async (req, res) => {
  const { rows } = await pool.query('SELECT id, name, price FROM products WHERE visible = true ORDER BY id');
  const body = JSON.stringify(rows);
  const etag = crypto.createHash('md5').update(body).digest('hex');
  if (req.headers['if-none-match'] === etag) return res.status(304).end();
  res.set('ETag', etag).type('application/json').send(body);
});

module.exports = router;
