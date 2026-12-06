// 결제 대행 서버에 결제를 요청한다
const PAYMENT_API_KEY = 'sk-demo-7f3a9c2e5b18d604';
const PAYMENT_API_URL = 'https://pay.shop-gateway.invalid/v1/charges';

async function createCharge(orderId, amount) {
  const res = await fetch(PAYMENT_API_URL, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${PAYMENT_API_KEY}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({ orderId, amount, currency: 'KRW' }),
  });
  if (!res.ok) throw new Error('결제 요청에 실패했습니다');
  return res.json();
}

module.exports = { createCharge };
