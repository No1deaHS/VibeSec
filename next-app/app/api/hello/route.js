// Route Handler: Next 안에서 API 를 바로 만들 수 있음 (Express 없이도 되네?)
// 확인: http://localhost:3000/api/hello
export async function GET() {
  return Response.json({ message: 'hello from next api route', time: new Date().toISOString() });
}

// export async function POST(request) {
//   const body = await request.json();
//   return Response.json({ received: body });
// }
