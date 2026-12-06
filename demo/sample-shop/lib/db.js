const { Pool } = require('pg');

// 접속 정보는 환경 변수에서 읽는다
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

module.exports = { pool };
