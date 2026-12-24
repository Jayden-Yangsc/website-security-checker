'use strict';

const { assertPublicUrl } = require('./ssrfGuard');
const { evaluateResponse } = require('./checks');
const { fetchCertificate } = require('./tls');

const MAX_REDIRECTS = 5;
const TIMEOUT_MS = 8000;

const http = require('node:http');
const https = require('node:https');

/**
 * Default fetch used by the scanner. A security checker must still report
 * on sites whose certificate is expired or self-signed, so TLS validation
 * is deliberately not enforced here (rejectUnauthorized: false); the TLS
 * check scores the certificate separately. Only status and headers are
 * read, the body is discarded.
 */
function insecureFetch(url, { headers = {}, signal } = {}) {
  return new Promise((resolve, reject) => {
    const transport = url.protocol === 'https:' ? https : http;
    const req = transport.request({
      protocol: url.protocol,
      hostname: url.hostname.replace(/^\[|\]$/g, ''),
      port: url.port ? Number(url.port) : undefined,
      path: `${url.pathname}${url.search}`,
      method: 'GET',
      headers,
      rejectUnauthorized: false,
      servername: url.hostname.replace(/^\[|\]$/g, ''),
    }, (res) => {
      const responseHeaders = new Headers();
      for (const [name, value] of Object.entries(res.headers)) {
        if (Array.isArray(value)) {
          for (const item of value) responseHeaders.append(name, item);
        } else if (value !== undefined) {
          responseHeaders.set(name, value);
        }
      }
      res.resume(); // discard the body unread
      resolve({
        status: res.statusCode,
        headers: responseHeaders,
        body: { cancel: async () => res.destroy() },
      });
    });
    req.setTimeout(TIMEOUT_MS, () => {
      const err = new Error('The site took too long to respond.');
      err.name = 'TimeoutError';
      req.destroy(err);
    });
    if (signal) {
      if (signal.aborted) req.destroy(signal.reason);
      else signal.addEventListener('abort', () => req.destroy(signal.reason), { once: true });
    }
    req.once('error', reject);
    req.end();
  });
}

/**
 * Fetch a URL defensively and evaluate the final response.
 *
 * - Every hop (including each redirect target) passes the SSRF guard again,
 *   so a public URL cannot redirect the scanner at a private address.
 * - Redirects are followed manually and capped.
 * - The request times out and the response body is discarded unread:
 *   only status and headers are needed, so nothing large is downloaded.
 *
 * Known limitation: DNS is re-resolved by fetch after validation, so a
 * DNS-rebinding (TOCTOU) window remains. Pinning the validated IP is a
 * later hardening step; see README.
 */
async function scanUrl(input, { fetchFn = insecureFetch, lookup, fetchCertificateFn = fetchCertificate, now } = {}) {
  let current = input;
  const redirectChain = [];

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const { url } = await assertPublicUrl(current, lookup);
    const response = await fetchFn(url, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { 'User-Agent': 'WebsiteSecurityChecker/0.1 (+defensive header check)' },
    });
    // Headers are all we need; never read the body.
    if (response.body) await response.body.cancel().catch(() => {});

    const location = response.headers.get('location');
    const isRedirect = response.status >= 300 && response.status < 400 && location;
    redirectChain.push({ url: url.toString(), status: response.status });

    if (!isRedirect) {
      const headers = {};
      response.headers.forEach((value, name) => { headers[name.toLowerCase()] = value; });
      const setCookies = typeof response.headers.getSetCookie === 'function'
        ? response.headers.getSetCookie()
        : [];
      let certificate = null;
      if (url.protocol === 'https:') {
        try {
          certificate = await fetchCertificateFn(url, { lookup });
        } catch (err) {
          certificate = { error: err.message };
        }
      }
      const { score, grade, checks } = evaluateResponse({
        finalUrl: url,
        headers,
        setCookies,
        certificate,
        now,
      });
      return {
        url: input,
        finalUrl: url.toString(),
        statusCode: response.status,
        redirectChain,
        score,
        grade,
        checks,
        certificate: certificate && !certificate.error ? certificate : null,
      };
    }

    if (hop === MAX_REDIRECTS) {
      throw new Error(`Too many redirects (more than ${MAX_REDIRECTS}).`);
    }
    current = new URL(location, url).toString();
  }
  throw new Error('Scan failed.'); // unreachable; loop always returns or throws
}

module.exports = { scanUrl, insecureFetch, MAX_REDIRECTS, TIMEOUT_MS };
