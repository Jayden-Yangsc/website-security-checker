const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
  SsrfError,
  isBlockedIp,
  parseAndValidateUrl,
  assertPublicUrl,
} = require('../utils/ssrfGuard');

test('blocks private, loopback, link-local and reserved IPv4', () => {
  for (const ip of [
    '127.0.0.1',
    '10.0.0.5',
    '172.16.1.1',
    '172.31.255.255',
    '192.168.1.1',
    '169.254.169.254', // cloud metadata
    '100.64.0.1', // CGNAT
    '0.0.0.0',
    '224.0.0.1', // multicast
    '255.255.255.255',
    '192.0.2.1', // documentation range
  ]) {
    assert.equal(isBlockedIp(ip), true, ip);
  }
});

test('allows public IPv4', () => {
  for (const ip of ['8.8.8.8', '1.1.1.1', '172.32.0.1', '203.0.114.1']) {
    assert.equal(isBlockedIp(ip), false, ip);
  }
});

test('blocks loopback, link-local, unique-local and mapped IPv6', () => {
  for (const ip of [
    '::1',
    '::',
    'fe80::1',
    'fc00::1',
    'fd12:3456::1',
    'ff02::1',
    '2001:db8::1',
    '::ffff:192.168.0.1', // IPv4-mapped private
    '::ffff:127.0.0.1',
  ]) {
    assert.equal(isBlockedIp(ip), true, ip);
  }
});

test('allows public IPv6', () => {
  assert.equal(isBlockedIp('2606:4700:4700::1111'), false);
  assert.equal(isBlockedIp('::ffff:8.8.8.8'), false);
});

test('rejects non-http(s) schemes and embedded credentials', () => {
  assert.throws(() => parseAndValidateUrl('file:///etc/passwd'), SsrfError);
  assert.throws(() => parseAndValidateUrl('ftp://example.com'), SsrfError);
  assert.throws(() => parseAndValidateUrl('https://user:pass@example.com'), SsrfError);
  assert.throws(() => parseAndValidateUrl('not a url'), SsrfError);
  assert.throws(() => parseAndValidateUrl(''), SsrfError);
});

test('rejects localhost and internal hostnames', () => {
  assert.throws(() => parseAndValidateUrl('http://localhost:5000'), SsrfError);
  assert.throws(() => parseAndValidateUrl('http://app.localhost'), SsrfError);
  assert.throws(() => parseAndValidateUrl('http://printer.local'), SsrfError);
  assert.throws(() => parseAndValidateUrl('http://db.internal'), SsrfError);
});

test('rejects literal private IPs in the URL', () => {
  assert.throws(() => parseAndValidateUrl('http://127.0.0.1/admin'), SsrfError);
  assert.throws(() => parseAndValidateUrl('http://169.254.169.254/latest/meta-data'), SsrfError);
  assert.throws(() => parseAndValidateUrl('http://[::1]/'), SsrfError);
});

test('accepts a normal public URL', () => {
  const url = parseAndValidateUrl('https://example.com/path?q=1');
  assert.equal(url.hostname, 'example.com');
});

test('assertPublicUrl rejects hostnames resolving to private IPs', async () => {
  const fakeLookup = async () => [{ address: '192.168.1.10', family: 4 }];
  await assert.rejects(
    () => assertPublicUrl('https://sneaky.example.com', fakeLookup),
    SsrfError,
  );
});

test('assertPublicUrl rejects if ANY resolved IP is private', async () => {
  const fakeLookup = async () => [
    { address: '93.184.216.34', family: 4 },
    { address: '10.0.0.1', family: 4 },
  ];
  await assert.rejects(
    () => assertPublicUrl('https://mixed.example.com', fakeLookup),
    SsrfError,
  );
});

test('assertPublicUrl accepts hostnames resolving to public IPs', async () => {
  const fakeLookup = async () => [{ address: '93.184.216.34', family: 4 }];
  const { url, addresses } = await assertPublicUrl('https://example.com', fakeLookup);
  assert.equal(url.hostname, 'example.com');
  assert.deepEqual(addresses, ['93.184.216.34']);
});
