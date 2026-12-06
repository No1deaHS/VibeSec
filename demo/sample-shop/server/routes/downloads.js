const express = require('express');
const fs = require('fs/promises');
const path = require('path');

const router = express.Router();
const INVOICE_DIR = path.join(__dirname, '..', '..', 'storage', 'invoices');

// 주문 영수증 PDF 내려받기
router.get('/invoice', async (req, res) => {
  const filePath = path.join(INVOICE_DIR, req.query.file);
  const pdf = await fs.readFile(filePath);
  res.type('application/pdf').send(pdf);
});

module.exports = router;
