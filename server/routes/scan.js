const express = require('express');
const { SsrfError } = require('../utils/ssrfGuard');
const { scanUrl } = require('../utils/scanner');

const router = express.Router();

/**
 * POST /api/scan  { "url": "https://example.com" }
 *
 * Validates the URL (SSRF guard on the initial URL and every redirect hop),
 * fetches response headers defensively, and returns a score with per-check
 * results and remediation advice, including the TLS certificate check.
 * MySQL persistence is the next roadmap step; see README.
 */
router.post('/', async (req, res, next) => {
  try {
    const { url } = req.body || {};
    const result = await scanUrl(url);
    res.json(result);
  } catch (err) {
    if (err instanceof SsrfError) {
      return res.status(400).json({ error: err.message });
    }
    if (err.name === 'TimeoutError' || err.name === 'AbortError') {
      return res.status(504).json({ error: 'The site took too long to respond.' });
    }
    if (/Too many redirects/.test(err.message)) {
      return res.status(502).json({ error: err.message });
    }
    return next(err);
  }
});

module.exports = router;
