import fs from 'fs';
import path from 'path';
import https from 'https';
import crypto from 'crypto';
import express from 'express';
import fetch from 'node-fetch';
import cookieParser from 'cookie-parser';
import morgan from 'morgan';
import { createProxyMiddleware } from 'http-proxy-middleware';
import rateLimit from 'express-rate-limit';

// Allow self-signed certs globally (dev-friendly)
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

// --------- ENV ----------
const {
  PORT = 8443,
  UV_TARGET = 'http://ultraviolet:8080',
  JELLYFIN_TARGET = 'http://jellyfin:8096',
  MATTERMOST_URL = '',
  COOKIE_SECRET = 'change_me_long_random',
  ONE_TIME_PATS = 'true'
} = process.env;

if (!MATTERMOST_URL) {
  console.error('❌ MATTERMOST_URL env var not set!');
  process.exit(1);
}

// HTTPS certs for this proxy
const cert = fs.readFileSync('/certs/uv.crt');
const key  = fs.readFileSync('/certs/uv.key');

// Express basics
const app = express();
app.disable('x-powered-by');
app.use(morgan('combined'));
app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.use(cookieParser(COOKIE_SECRET));

// --------- One-time PAT storage ---------
const stateDir = '/app/state';
const usedFile = path.join(stateDir, 'used_pats.txt');
if (!fs.existsSync(stateDir)) fs.mkdirSync(stateDir, { recursive: true });

let usedHashes = new Set();
if (fs.existsSync(usedFile)) {
  try {
    const lines = fs.readFileSync(usedFile, 'utf8').split('\n').map(l => l.trim()).filter(Boolean);
    usedHashes = new Set(lines);
  } catch { usedHashes = new Set(); }
}
const hashPAT = (t) => crypto.createHash('sha256').update(String(t)).digest('hex');
const markUsed = (h) => {
  usedHashes.add(h);
  fs.writeFileSync(usedFile, Array.from(usedHashes).join('\n') + '\n', 'utf8');
};

// --------- Mattermost PAT validation ---------
const mmAgent = new https.Agent({ rejectUnauthorized: false }); // accept self-signed

async function validatePAT(token) {
  try {
    const base = MATTERMOST_URL.replace(/\/+$/,'');
    const res = await fetch(`${base}/api/v4/users/me`, {
      headers: { Authorization: `Bearer ${token}` },
      timeout: 10_000,
      agent: mmAgent,
    });
    if (res.status !== 200) return null;
    const user = await res.json();
    return { id: user.id, username: user.username };
  } catch {
    return null;
  }
}

// --------- Login (flashy) ---------
const authLimiter = rateLimit({ windowMs: 60_000, max: 20 });

app.get('/__login', (_req, res) => {
  res.type('html').send(`<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <title>Login</title>
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <style>
    body {
      margin:0; height:100vh; display:grid; place-items:center; color:#fff;
      font-family:system-ui,Segoe UI,Roboto,Helvetica,Arial;
      background: radial-gradient(60% 80% at 20% 10%, #15204a 0%, transparent 60%),
                  radial-gradient(60% 60% at 90% 10%, #2a1048 0%, transparent 60%),
                  linear-gradient(135deg,#141E30,#243B55);
      overflow:hidden;
    }
    .sheen{position:fixed; inset:-40%; filter:blur(40px);
      background:
        radial-gradient(35rem 35rem at 20% 30%, rgba(0,231,255,.18), transparent 60%),
        radial-gradient(40rem 40rem at 80% 20%, rgba(123,97,255,.16), transparent 60%),
        radial-gradient(45rem 45rem at 60% 80%, rgba(255,106,0,.16), transparent 60%);
      animation:float 18s ease-in-out infinite; pointer-events:none;}
    @keyframes float{
      0%,100%{transform:translate3d(0,0,0)}
      33%{transform:translate3d(-2%, 3%, 0)}
      66%{transform:translate3d(2%, -2%, 0)}
    }
    .card{
      width:min(460px, 92vw);
      background: linear-gradient(180deg, rgba(255,255,255,.08), rgba(255,255,255,.03));
      border:1px solid rgba(255,255,255,.18); border-radius:16px; padding:28px;
      box-shadow: 0 20px 60px rgba(0,0,0,.45), 0 0 60px rgba(0,231,255,.08);
      backdrop-filter: blur(10px); text-align:center;
    }
    h2{margin:0 0 .75rem}
    p{opacity:.9;margin:0 0 1.25rem}
    input{
      width:100%; padding:.9rem; border:none; border-radius:10px; margin:.25rem 0 1rem;
      background: rgba(255,255,255,.12); color:#fff; outline:none;
    }
    button{
      width:100%; padding:.85rem 1rem; border:none; border-radius:10px; cursor:pointer;
      color:#0b0f14; font-weight:800; letter-spacing:.2px;
      background:linear-gradient(90deg,#00e7ff,#7b61ff);
      box-shadow:0 8px 24px rgba(0,231,255,.28), 0 6px 18px rgba(123,97,255,.22);
    }
  </style>
</head>
<body>
  <div class="sheen" aria-hidden="true"></div>
  <div class="card">
    <h2>🔐 Secure Access</h2>
    <p>Enter your Mattermost Personal Access Token.</p>
    <form method="POST" action="/__login">
      <input name="token" type="password" placeholder="Mattermost PAT" autocomplete="off" />
      <button>Continue</button>
    </form>
  </div>
</body>
</html>`);
});

app.post('/__login', authLimiter, async (req, res) => {
  const token = (req.body?.token || '').trim();
  if (!token) return res.status(400).send('Missing token.');

  const patHash = hashPAT(token);
  if (ONE_TIME_PATS === 'true' && usedHashes.has(patHash)) {
    return res.status(401).send('Token already used.');
  }

  const user = await validatePAT(token);
  if (!user) return res.status(401).send('Invalid token.');

  if (ONE_TIME_PATS === 'true') markUsed(patHash);

  // session cookies (2h)
  res.cookie('uv_session', crypto.randomBytes(24).toString('base64url'), {
    httpOnly: true, sameSite: 'Lax', secure: true, signed: true, maxAge: 7*24*60*60*1000
  });
  res.cookie('uv_pat', token, {
    httpOnly: true, sameSite: 'Lax', secure: true, signed: true, maxAge: 7*24*60*60*1000
  });

  res.redirect('/home');
});

app.post('/__logout', (_req, res) => {
  res.clearCookie('uv_session');
  res.clearCookie('uv_pat');
  res.redirect('/__login');
});

// --------- Homepage (PAT required) ----------
app.get('/home', async (req, res) => {
  const session = req.signedCookies?.uv_session;
  const pat = req.signedCookies?.uv_pat;
  if (!session || !pat) return res.redirect('/__login');
  const user = await validatePAT(pat);
  if (!user) { res.clearCookie('uv_session'); res.clearCookie('uv_pat'); return res.redirect('/__login'); }

  res.type('html').send(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Home</title>
<style>
  :root{--bg1:#0f0c29; --bg2:#302b63; --bg3:#24243e; --border: rgba(255,255,255,.18); --text:#eaf0ff;}
  html,body{height:100%} body{margin:0;color:var(--text);font-family:ui-sans-serif,system-ui,Segoe UI,Roboto,Helvetica,Arial;
    background: radial-gradient(60% 80% at 20% 10%, #15204a 0%, transparent 60%),
                radial-gradient(60% 60% at 90% 10%, #2a1048 0%, transparent 60%),
                linear-gradient(135deg,var(--bg1),var(--bg2),var(--bg3)); overflow:hidden;}
  .wrap{position:relative;height:100%;display:flex;align-items:center;justify-content:center;padding:clamp(16px,2vw,40px)}
  .container{width:min(1100px,92vw);text-align:center}
  .title{font-size:clamp(1.8rem,4vw,3rem);font-weight:900;margin-bottom:1rem}
  .grid{display:grid;grid-template-columns:repeat(3,1fr);gap:clamp(14px,2vw,24px)}@media(max-width:900px){.grid{grid-template-columns:1fr}}
  .card{border-radius:18px;background:linear-gradient(180deg,rgba(255,255,255,.06),rgba(255,255,255,.03));
    border:1px solid var(--border);backdrop-filter:blur(8px);min-height:140px;transition:.25s;display:flex}
  .card:hover{transform:translateY(-6px);box-shadow:0 18px 50px rgba(0,0,0,.45),0 0 40px rgba(0,231,255,.12);
    border-color:rgba(255,255,255,.35)} .card a{flex:1;display:flex;align-items:center;justify-content:center;
    text-decoration:none;color:#0b0f14;font-weight:800;letter-spacing:.2px;padding:1rem;background:linear-gradient(90deg,#00e7ff,#7b61ff)}
  .logout{margin-top:1.5rem;background:transparent;color:#ffb3b3;border:1px solid rgba(255,179,179,.4);padding:.55rem .9rem;border-radius:10px;cursor:pointer}
</style></head>
<body>
  <div class="wrap"><div class="container">
    <div class="title">CroxyProxy 2.0</div>
    <h2>Welcome, ${user.username} ✨</h2>
    <div class="grid">
      <div class="card"><a href="/">Ultraviolet</a></div>
      <div class="card"><a href="/jellyfin">Jellyfin</a></div>
      <div class="card"><a href="/mattermost">Mattermost</a></div>
    </div>
    <form method="POST" action="/__logout"><button class="logout">Logout</button></form>
  </div></div>
</body></html>`);
});

// --------- Auth middleware for protected apps ----------
const authMiddleware = async (req, res, next) => {
  const session = req.signedCookies?.uv_session;
  const pat = req.signedCookies?.uv_pat;
  if (!session || !pat) return res.redirect('/__login');
  const ok = await validatePAT(pat);
  if (!ok) return res.redirect('/__login');
  next();
};

// --- Bare server (no /v2, just /bare) ---
app.use('/bare', authMiddleware, createProxyMiddleware({
  target: 'http://bare:8081',
  changeOrigin: true,
  ws: true,
  pathRewrite: (p) => p.replace(/^\/bare/, ''), // strip /bare
}));

// --- bare-mux assets ---
app.use('/baremux', authMiddleware, createProxyMiddleware({
  target: UV_TARGET,
  changeOrigin: true,
  ws: true,
}));

// --------- UV at root ---------
app.use('/', authMiddleware, createProxyMiddleware({
  target: UV_TARGET,
  changeOrigin: true,
  ws: true,
  xfwd: false,
  onProxyRes(proxyRes, req) {
    const ct = proxyRes.headers['content-type'];
    if (!ct && (req.url === '/' || req.url.startsWith('/index'))) {
      proxyRes.headers['content-type'] = 'text/html; charset=utf-8';
    }
    if (!ct && req.url.endsWith('.js'))  proxyRes.headers['content-type'] = 'application/javascript; charset=utf-8';
    if (!ct && req.url.endsWith('.css')) proxyRes.headers['content-type'] = 'text/css; charset=utf-8';
    if (!ct && req.url.endsWith('.json')) proxyRes.headers['content-type'] = 'application/json; charset=utf-8';
    if (!ct && (req.url.endsWith('.svg') || req.url.endsWith('.svgz'))) proxyRes.headers['content-type'] = 'image/svg+xml';
    if (req.url.endsWith('sw.js')) {
      proxyRes.headers['Service-Worker-Allowed'] = '/';
      proxyRes.headers['Cache-Control'] = 'no-store';
    }
  },
  onProxyReq(proxyReq) {
    ['x-forwarded-for','x-forwarded-host','x-forwarded-proto','via'].forEach(h => proxyReq.removeHeader?.(h));
  }
}));

// --------- Jellyfin protected ---------
app.use('/jellyfin', authMiddleware, createProxyMiddleware({
  target: JELLYFIN_TARGET,
  changeOrigin: true,
  ws: true,
  xfwd: true,
  secure: false,
  headers: { 'X-Forwarded-Prefix': '/jellyfin' },
  pathRewrite: { '^/jellyfin': '' }
}));

// --------- Mattermost direct ---------
app.use('/mattermost', createProxyMiddleware({
  target: MATTERMOST_URL,
  changeOrigin: true,
  ws: true,
  secure: false,
  xfwd: true,
  pathRewrite: { '^/mattermost': '' }
}));

// HTTPS server
https.createServer({ key, cert }, app).listen(PORT, () => {
  console.log(`✅ Auth proxy listening on https://0.0.0.0:${PORT}`);
});
