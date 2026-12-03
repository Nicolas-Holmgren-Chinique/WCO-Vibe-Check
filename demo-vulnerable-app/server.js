// Insecure on purpose: no security headers, a public /.env, and a bundle that leaks a (fake) key and its source map.
// It listens on 127.0.0.1 and serves only the files below, so it is safe to run locally.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  // dist/ holds app.js and moderate.js as a build tool would bundle them.
  '/assets/index-demo.js': ['dist/assets/index-demo.js', 'text/javascript; charset=utf-8'],
  '/assets/index-demo.js.map': ['dist/assets/index-demo.js.map', 'application/json'],
  '/.env': ['.env', 'text/plain; charset=utf-8'],
};

http.createServer((req, res) => {
  if (req.url === '/api/moderate') {
    res.writeHead(204).end(); // pretends to check the comment
    return;
  }
  const match = FILES[req.url.split('?')[0]];
  if (!match) {
    res.writeHead(404).end('Not found');
    return;
  }
  res.writeHead(200, { 'Content-Type': match[1] });
  res.end(fs.readFileSync(path.join(__dirname, match[0])));
}).listen(3000, '127.0.0.1', () => console.log('Vulnerable demo app: http://localhost:3000'));
