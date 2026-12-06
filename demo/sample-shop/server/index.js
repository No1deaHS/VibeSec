const express = require('express');
const products = require('./routes/products');
const catalog = require('./routes/catalog');
const downloads = require('./routes/downloads');

const app = express();
app.use(express.json());

app.use('/api/products', products);
app.use('/api/catalog', catalog);
app.use('/api/downloads', downloads);

const port = Number(process.env.PORT) || 4000;
app.listen(port, () => {
  console.log(`sample-shop api listening on ${port}`);
});
