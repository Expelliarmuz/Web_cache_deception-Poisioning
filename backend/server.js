const express = require('express');
const session = require('express-session');
const path = require('path');

const app = express();
const PORT = 3000;

// Parse URL-encoded form bodies
app.use(express.urlencoded({ extended: false }));

// Session middleware — in-memory store, fine for an isolated lab.
// Session cookie is named 'connect.sid' (express-session default).
// Note: the attacker never needs to steal this cookie — that's what makes
// WCD distinct from session hijacking.
app.use(session({
  secret: 'wcd-lab-secret-key-not-for-production',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax' }
}));

// Serve REAL static files from /public (contrast case for the report).
// e.g. GET /style.css → serves public/style.css with a proper Cache-Control.
// maxAge:600 gives Nginx something to actually cache (max-age=600 in the
// Cache-Control header), so authenticated requests will show BYPASS instead
// of MISS — demonstrating FIX 2 (proxy_cache_bypass $http_cookie).
app.use(express.static(path.join(__dirname, 'public'), { maxAge: 600000 }));

// ── Root: login form ───────────────────────────────────────────────────────────
app.get('/', (req, res) => {
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>SecurePortal Bank — Login</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <div class="container">
    <h1>SecurePortal Bank</h1>
    <h2>Sign In</h2>
    <form method="POST" action="/login">
      <label>Username
        <input type="text" name="username" autocomplete="username">
      </label>
      <label>Password
        <input type="password" name="password" autocomplete="current-password">
      </label>
      <button type="submit">Login</button>
    </form>
  </div>
</body>
</html>`);
});

// ── Login handler ──────────────────────────────────────────────────────────────
app.post('/login', (req, res) => {
  const { username, password } = req.body;

  // Single hardcoded user — sufficient for a lab environment.
  if (username === 'ruchi' && password === 'password123') {
    req.session.user = username;
    return res.redirect('/dashboard');
  }

  res.status(401).send('Invalid credentials. <a href="/">Try again</a>');
});

// ── Dashboard — VULNERABLE ROUTE (path-info leniency) ─────────────────────────
// Matches BOTH /dashboard AND any trailing subpath:
//   /dashboard/report.css, /dashboard/x.js, /dashboard/anything.png …
// This is the deliberate application-layer flaw that enables WCD.
app.get('/dashboard*', (req, res) => {
  if (!req.session.user) {
    return res.redirect('/');
  }

  // IMPORTANT: the backend sets the correct header. It is telling the proxy
  // "do not store this — it is private user data." Nginx ignores this for
  // static-looking extensions (proxy_ignore_headers Cache-Control). That
  // disregard is the infrastructure-layer flaw and the crux of the CVE class.
  res.set('Cache-Control', 'private, no-store');
  // X-Cached-At is the generation timestamp, frozen inside the Nginx cache.
  // On a HIT, this header stays at the original time while Nginx updates the
  // Date header to the current time — the gap between the two IS the cache age.
  res.set('X-Cached-At', new Date().toUTCString());

  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>SecurePortal Bank — Dashboard</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <div class="container">
    <h1>SecurePortal Bank</h1>
    <h2>Welcome, ${req.session.user}!</h2>
    <div class="account-info">
      <h3>Account Summary</h3>
      <p><strong>Account Number:</strong> 1234-5678-9012-3456</p>
      <p><strong>Balance:</strong> $42,000.00</p>
      <p><strong>Last Transaction:</strong> &minus;$250.00 on 2026-07-10 (Groceries)</p>
      <p><strong>Email:</strong> ruchi@secureportalbank.com</p>
      <p><strong>SSN (partial):</strong> ***-**-6789</p>
      <p><strong>Phone:</strong> +1 (613) 555-0187</p>
    </div>
    <a href="/logout" class="logout-btn">Logout</a>
  </div>
</body>
</html>`);
});

// ── Logout ─────────────────────────────────────────────────────────────────────
app.get('/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/');
  });
});

// ── Support page — VULNERABLE to Web Cache Poisoning ──────────────────────────
// The backend reflects X-Forwarded-Host into the HTML (a common real-world
// pattern: apps build password-reset / support links from request headers).
// The flaw is entirely in Nginx: it caches this page with a key that excludes
// X-Forwarded-Host, so one attacker-controlled request poisons the cached copy
// that every subsequent legitimate visitor receives.
app.get('/support', (req, res) => {
  const host = req.get('X-Forwarded-Host') || req.get('host');
  // Correct, legitimate header for a genuinely public, shared page —
  // contrast this with the dashboard's Cache-Control: private, no-store.
  res.set('Cache-Control', 'public, max-age=600');
  // Generation timestamp — same age-evidence trick as the dashboard route.
  res.set('X-Cached-At', new Date().toUTCString());
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>SecurePortal Bank — Support</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <div class="container">
    <h1>SecurePortal Bank</h1>
    <h2>Customer Support</h2>
    <p>Having trouble with your account?</p>
    <p>Visit our <a href="http://${host}/reset-password">password reset page</a>
       or call us at +1 (613) 555-0100.</p>
    <p style="margin-top:1.25rem;font-size:0.8rem;color:#718096">
      Serving request via host: <strong>${host}</strong>
    </p>
  </div>
</body>
</html>`);
});

app.listen(PORT, () => {
  console.log(`[backend] SecurePortal Bank listening on port ${PORT}`);
});
