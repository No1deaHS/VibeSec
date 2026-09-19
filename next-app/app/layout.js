// App Router 는 layout.js 가 필수. 모든 페이지를 감싸줌
export const metadata = {
  title: 'Next 공부 - 메모장',
};

export default function RootLayout({ children }) {
  return (
    <html lang="ko">
      <body style={{ fontFamily: 'sans-serif', maxWidth: 480, margin: '40px auto' }}>
        <nav>
          <a href="/">홈</a> | <a href="/about">소개</a>
        </nav>
        {children}
      </body>
    </html>
  );
}
