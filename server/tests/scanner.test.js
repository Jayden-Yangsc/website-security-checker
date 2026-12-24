const { test } = require('node:test');
const assert = require('node:assert/strict');
const { scanUrl } = require('../utils/scanner');
const { SsrfError } = require('../utils/ssrfGuard');

// Pretend every hostname resolves to a public address.
const goodCertificate = {
  validFrom: '2026-01-01T00:00:00.000Z',
  validTo: '2027-06-01T00:00:00.000Z',
  issuer: 'Test CA',
  subject: 'example.com',
  authorized: true,
  authorizationError: null,
};
const fetchGoodCertificate = async () => goodCertificate;

const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];

function fakeResponse(status, headers = {}) {
  return new Response(null, { status, headers });
}

test('follows an HTTP -> HTTPS redirect and scores the final response', async () => {
  const fetchFn = async (url) => {
    if (url.protocol === 'http:') {
      return fakeResponse(301, { location: 'https://example.com/' });
    }
    return fakeResponse(200, {
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'content-security-policy': "default-src 'self'",
      'x-frame-options': 'SAMEORIGIN',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
    });
  };
  const result = await scanUrl('http://example.com', { fetchFn, lookup: publicLookup, fetchCertificateFn: fetchGoodCertificate, now: new Date('2026-12-24T00:00:00.000Z') });
  assert.equal(result.finalUrl, 'https://example.com/');
  assert.equal(result.redirectChain.length, 2);
  assert.equal(result.score, 100);
  assert.equal(result.certificate.issuer, 'Test CA');
  assert.equal(result.checks.find((c) => c.id === 'tls-certificate').status, 'pass');
});

test('a redirect to a private address is blocked by the SSRF guard', async () => {
  const fetchFn = async () => fakeResponse(302, { location: 'http://127.0.0.1/admin' });
  await assert.rejects(
    () => scanUrl('https://example.com', { fetchFn, lookup: publicLookup }),
    SsrfError
  );
});

test('redirect loops are capped', async () => {
  const fetchFn = async () => fakeResponse(302, { location: 'https://example.com/loop' });
  await assert.rejects(
    () => scanUrl('https://example.com', { fetchFn, lookup: publicLookup }),
    /Too many redirects/
  );
});

test('an expired certificate lowers the score instead of crashing the scan', async () => {
  const fetchFn = async () => fakeResponse(200, {
    'strict-transport-security': 'max-age=31536000; includeSubDomains',
    'content-security-policy': "default-src 'self'",
    'x-frame-options': 'SAMEORIGIN',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
  });
  const result = await scanUrl('https://example.com', {
    fetchFn,
    lookup: publicLookup,
    fetchCertificateFn: async () => ({ ...goodCertificate, validTo: '2026-01-01T00:00:00.000Z' }),
    now: new Date('2026-12-24T00:00:00.000Z'),
  });
  const tls = result.checks.find((c) => c.id === 'tls-certificate');
  assert.equal(tls.status, 'fail');
  assert.ok(result.score < 100);
});

test('default fetch reads status and headers without enforcing TLS validation', async () => {
  const http = require('node:http');
  const { insecureFetch } = require('../utils/scanner');
  const server = http.createServer((req, res) => {
    res.writeHead(200, {
      'x-content-type-options': 'nosniff',
      'set-cookie': ['a=1; Secure; HttpOnly; SameSite=Lax', 'b=2; Secure; HttpOnly; SameSite=Lax'],
    });
    res.end('body that must be discarded');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const { port } = server.address();
    const response = await insecureFetch(new URL(`http://127.0.0.1:${port}/`), { headers: {} });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(response.headers.getSetCookie().length, 2);
  } finally {
    server.close();
  }
});
