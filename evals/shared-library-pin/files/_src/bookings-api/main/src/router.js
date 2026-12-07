const routes = [];

function add(method, pattern, handlers) {
  const names = [];
  const source = pattern.replace(/:([a-z]+)/g, (_, name) => {
    names.push(name);
    return '([^/]+)';
  });
  routes.push({ method, regex: new RegExp(`^${source}$`), names, handlers });
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 100000) req.destroy();
    });
    req.on('end', () => resolve(raw));
    req.on('error', reject);
  });
}

async function handle(req, res) {
  const path = req.url.split('?')[0];
  const route = routes.find((r) => r.method === req.method && r.regex.test(path));
  if (!route) return res.writeHead(404).end();
  const values = path.match(route.regex).slice(1);
  req.params = Object.fromEntries(route.names.map((name, i) => [name, values[i]]));
  req.rawBody = await readBody(req);
  try {
    req.body = req.rawBody ? JSON.parse(req.rawBody) : {};
  } catch {
    return res.writeHead(400).end();
  }
  res.json = (status, value) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value));
  let i = 0;
  const next = () => Promise.resolve(route.handlers[i++](req, res, next)).catch(() => res.writeHead(502).end());
  return next();
}

module.exports = {
  handle,
  get: (pattern, ...handlers) => add('GET', pattern, handlers),
  post: (pattern, ...handlers) => add('POST', pattern, handlers),
};
