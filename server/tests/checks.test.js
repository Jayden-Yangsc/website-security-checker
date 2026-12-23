const { test } = require('node:test');
const assert = require('node:assert/strict');
const { evaluateResponse, parseCookie } = require('../utils/checks');

const goodHeaders = {
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
};

test('a well-configured HTTPS site scores A', () => {
  const { score, grade, checks } = evaluateResponse({
    finalUrl: new URL('https://example.com'),
    headers: goodHeaders,
    setCookies: ['session=abc; Secure; HttpOnly; SameSite=Lax'],
  });
  assert.equal(score, 100);
  assert.equal(grade, 'A');
  assert.ok(checks.every((c) => c.status === 'pass'));
});

test('plain HTTP with no headers scores F with recommendations', () => {
  const { score, grade, checks } = evaluateResponse({
    finalUrl: new URL('http://example.com'),
    headers: {},
    setCookies: [],
  });
  assert.equal(score, 0);
  assert.equal(grade, 'F');
  assert.ok(checks.every((c) => c.recommendation));
  // No cookies observed: cookie check is excluded, not guessed.
  assert.equal(checks.find((c) => c.id === 'cookie-flags'), undefined);
});

test('weak HSTS and unsafe CSP are warnings, not passes', () => {
  const { checks } = evaluateResponse({
    finalUrl: new URL('https://example.com'),
    headers: {
      ...goodHeaders,
      'strict-transport-security': 'max-age=300',
      'content-security-policy': "default-src * 'unsafe-inline'",
    },
    setCookies: [],
  });
  assert.equal(checks.find((c) => c.id === 'hsts').status, 'warn');
  assert.equal(checks.find((c) => c.id === 'csp').status, 'warn');
});

test('cookie flag problems are named per cookie', () => {
  const { checks } = evaluateResponse({
    finalUrl: new URL('https://example.com'),
    headers: goodHeaders,
    setCookies: ['session=abc; Path=/'],
  });
  const cookieCheck = checks.find((c) => c.id === 'cookie-flags');
  assert.equal(cookieCheck.status, 'warn');
  assert.match(cookieCheck.detail, /session: missing Secure/);
  assert.match(cookieCheck.detail, /missing HttpOnly/);
  assert.match(cookieCheck.detail, /missing SameSite/);
});

test('parseCookie reads flags case-insensitively', () => {
  const cookie = parseCookie('id=1; secure; HTTPONLY; samesite=Strict');
  assert.deepEqual(cookie, { name: 'id', secure: true, httpOnly: true, sameSite: 'Strict' });
});
