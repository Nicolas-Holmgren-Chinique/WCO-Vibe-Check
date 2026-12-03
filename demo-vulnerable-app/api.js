// Sample backend code for the VibeCheck demo. It is only scanned, never run.
const express = require('express');
const cors = require('cors');
const db = require('./db');

const app = express();

// Issue 3: a (fake) API key written straight into the code.
const openaiKey = 'sk-FAKE-vibecheck-demo-key-000000000000';

// Issue 4: every website may call this API.
app.use(cors({ origin: '*' }));

app.get('/users', async (req, res) => {
  // Issue 5: the visitor's input becomes part of the SQL command.
  const rows = await db.query("SELECT * FROM users WHERE name = '" + req.query.name + "'");
  res.json(rows);
});

module.exports = { app, openaiKey };
