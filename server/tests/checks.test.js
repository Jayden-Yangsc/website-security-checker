const { test } = require('node:test');
const assert = require('node:assert/strict');
const { evaluateResponse, evaluateTls, parseCookie } = require('../utils/checks');

const goodCertificate = {
  validFrom: '2026-01-01T00:00:00.000Z',
  validTo: '2027-06-01T00:00:00.000Z',
  issuer: 'Test CA',
  subject: 'example.com',
  authorized: true,
  authorizationError: null,
};
const fetchGoodCertificate = async () => goodCertificate;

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
    certificate: goodCertificate,
    now: new Date('2026-12-24T00:00:00.000Z'),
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

test('TLS check passes a valid certificate and reports days remaining', () => {
  const check = evaluateTls(goodCertificate, true, new Date('2026-12-24T00:00:00.000Z'));
  assert.equal(check.status, 'pass');
  assert.equal(check.points, 15);
  assert.match(check.detail, /expires on 2027-06-01 \(159 days remaining\), issued by Test CA/);
});

test('TLS check fails expired and untrusted certificates', () => {
  const now = new Date('2026-12-24T00:00:00.000Z');
  const expired = evaluateTls(
    { ...goodCertificate, validTo: '2026-12-01T00:00:00.000Z' }, true, now);
  assert.equal(expired.status, 'fail');
  assert.match(expired.detail, /expired on 2026-12-01/);
  const untrusted = evaluateTls(
    { ...goodCertificate, authorized: false, authorizationError: 'self-signed certificate' },
    true, now);
  assert.equal(untrusted.status, 'fail');
  assert.match(untrusted.detail, /validation failed \(self-signed certificate\)/);
});

test('TLS check warns when expiry is near and fails over plain HTTP', () => {
  const now = new Date('2026-12-24T00:00:00.000Z');
  const soon = evaluateTls(
    { ...goodCertificate, validTo: '2027-01-10T00:00:00.000Z' }, true, now);
  assert.equal(soon.status, 'warn');
  assert.equal(soon.points, 10);
  const plainHttp = evaluateTls(null, false, now);
  assert.equal(plainHttp.status, 'fail');
  assert.match(plainHttp.detail, /plain HTTP/);
});
