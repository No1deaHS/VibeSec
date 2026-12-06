const express = require('express');
const { pool } = require('../../lib/db');

const router = express.Router();

// 상품 검색: 이름에 검색어가 들어간 상품
router.get('/', async (req, res) => {
  const keyword = req.query.q || '';
  const sql = "SELECT id, name, price FROM products WHERE name LIKE '%" + keyword + "%' ORDER BY id DESC LIMIT 20";
  const { rows } = await pool.query(sql);
  res.json(rows);
});

// 상품 상세
router.get('/:id', async (req, res) => {
  const { rows } = await pool.query('SELECT id, name, price, description FROM products WHERE id = $1', [
    req.params.id,
  ]);
  if (!rows[0]) return res.status(404).json({ error: '상품을 찾을 수 없습니다' });
  res.json(rows[0]);
});

module.exports = router;
