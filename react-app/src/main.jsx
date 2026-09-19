import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App.jsx';

// StrictMode 때문에 useEffect 가 두 번 돌아서 콘솔 로그가 두 번 찍힘 (정상)
ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
