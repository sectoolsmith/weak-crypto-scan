const signing = require('./request-signing');
const requestId = require('./request-id');

// POST a JSON body to another backend service, signed so that the receiver's requireService lets it in.
async function post(baseUrl, path, payload) {
  const body = JSON.stringify(payload);
  const ts = Date.now();
  const response = await fetch(baseUrl + path, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-request-id': requestId.next(),
      'x-service-ts': String(ts),
      'x-service-signature': signing.sign('POST', path, ts, body),
    },
    body,
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) throw new Error(`${path} answered ${response.status}`);
  return response.json();
}

module.exports = { post };
