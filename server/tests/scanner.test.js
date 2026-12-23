const { test } = require('node:test');
const assert = require('node:assert/strict');
const { scanUrl } = require('../utils/scanner');
const { SsrfError } = require('../utils/ssrfGuard');

// Pretend every hostname resolves to a public address.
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
  const result = await scanUrl('http://example.com', { fetchFn, lookup: publicLookup });
  assert.equal(result.finalUrl, 'https://example.com/');
  assert.equal(result.redirectChain.length, 2);
  assert.equal(result.score, 100);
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
