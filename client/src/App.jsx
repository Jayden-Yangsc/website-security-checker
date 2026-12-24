import { useState } from 'react';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000';

const STATUS_LABELS = {
  pass: 'Pass',
  warn: 'Warning',
  fail: 'Fail',
};

function Report({ result }) {
  return (
    <section className="report" aria-live="polite">
      <div className="report-summary">
        <div className={`score score-${result.grade.toLowerCase()}`}>
          <span className="score-value">{result.score}</span>
          <span className="score-grade">Grade {result.grade}</span>
        </div>
        <div className="report-meta">
          <h2>Scan report</h2>
          <p>
            <strong>Final URL:</strong> {result.finalUrl}
          </p>
          <p>
            <strong>HTTP status:</strong> {result.statusCode}
          </p>
          {result.redirectChain.length > 1 && (
            <p>
              <strong>Redirects:</strong>{' '}
              {result.redirectChain.map((hop) => `${hop.url} (${hop.status})`).join(' → ')}
            </p>
          )}
        </div>
      </div>

      <ul className="checks">
        {result.checks.map((check) => (
          <li key={check.id} className="check">
            <div className="check-heading">
              <h3>{check.label}</h3>
              <span className={`badge badge-${check.status}`}>
                {STATUS_LABELS[check.status] || check.status}
              </span>
              <span className="points">
                {check.points}/{check.maxPoints}
              </span>
            </div>
            <p>{check.detail}</p>
            {check.recommendation && (
              <p className="recommendation">
                <strong>Fix:</strong> {check.recommendation}
              </p>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

export default function App() {
  const [url, setUrl] = useState('');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function handleSubmit(event) {
    event.preventDefault();
    setLoading(true);
    setError('');
    setResult(null);
    try {
      const response = await fetch(`${API_BASE_URL}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Scan failed.');
      }
      setResult(data);
    } catch (err) {
      setError(err.message || 'Could not reach the server.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="app">
      <h1>Website Security Checker</h1>
      <p>
        Check a site&apos;s HTTPS, TLS certificate, redirect chain, security
        headers and cookie flags. Only scan sites you own or are authorised to check.
      </p>

      <form onSubmit={handleSubmit} className="scan-form">
        <input
          type="url"
          required
          placeholder="https://example.com"
          value={url}
          onChange={(event) => setUrl(event.target.value)}
        />
        <button type="submit" disabled={loading}>
          {loading ? 'Scanning…' : 'Scan'}
        </button>
      </form>

      {error && <p className="error">{error}</p>}
      {result && <Report result={result} />}
    </main>
  );
}
