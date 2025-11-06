// reverse-proxy.js
// WARNING: Use only with test accounts and explicit permission.
// Production notes below.

const express = require('express');
const { createProxyMiddleware } = require('http-proxy-middleware');
const HttpsProxyAgent = require('https-proxy-agent');
const nodePersist = require('node-persist');
const helmet = require('helmet');
const morgan = require('morgan');
const url = require('url');

const PORT = process.env.PORT || 8443;
const TARGET_HOST = 'https://www.linkedin.com'; // target site

// session store: stores cookie string and upstream proxy per session id
// structure: { sid: { token, upstream, cookieString, lastUpdated } }
const SESSIONS_KEY = 'sessions';

(async () => {
  await nodePersist.init({ dir: './data', stringify: JSON.stringify, parse: JSON.parse, logging: false });

  // initialize if needed
  let sessions = (await nodePersist.getItem(SESSIONS_KEY)) || {};
  await nodePersist.setItem(SESSIONS_KEY, sessions);

  const app = express();
  app.use(helmet());
  app.use(morgan('combined'));
  app.use(express.json());
  app.use(express.urlencoded({ extended: true }));

  // --------- Admin endpoints to create sessions (call this from admin script) ----------
  // create session: returns token to give to user
  // body: { sid: "user1", upstream: "http://upstream-host:port" }
  app.post('/api/session/create', async (req, res) => {
    const { sid, upstream } = req.body;
    if (!sid || !upstream) return res.status(400).json({ error: 'sid and upstream required' });

    const token = (Math.random().toString(36).slice(2, 10)); // simple token; replace with stronger generation
    sessions = (await nodePersist.getItem(SESSIONS_KEY)) || {};
    sessions[sid] = { token, upstream, cookieString: null, lastUpdated: null };
    await nodePersist.setItem(SESSIONS_KEY, sessions);
    return res.json({ sid, token });
  });

  // optional: list sessions (admin)
  app.get('/api/session/list', async (req, res) => {
    sessions = (await nodePersist.getItem(SESSIONS_KEY)) || {};
    res.json(sessions);
  });

  // optional: clear session cookies
  app.post('/api/session/clear', async (req, res) => {
    const { sid } = req.body;
    if (!sid) return res.status(400).json({ error: 'sid required' });
    sessions = (await nodePersist.getItem(SESSIONS_KEY)) || {};
    if (sessions[sid]) {
      sessions[sid].cookieString = null;
      sessions[sid].lastUpdated = null;
      await nodePersist.setItem(SESSIONS_KEY, sessions);
      return res.json({ ok: true });
    }
    return res.status(404).json({ error: 'sid not found' });
  });

  // ---------------- Proxy middleware ----------------
  // This reverse proxy will accept requests to / (root) and forward to LinkedIn,
  // keeping path/query the same. Users must provide sid+token as query parameters
  // or via Authorization header: Authorization: Bearer <token>

  // Auth helper
  function authFromReq(req) {
    // prefer Authorization Bearer
    const auth = req.headers['authorization'];
    if (auth && auth.startsWith('Bearer ')) return auth.slice('Bearer '.length);
    // fallback to query param
    const parsed = url.parse(req.url, true);
    return parsed.query && parsed.query.token ? parsed.query.token : null;
  }

  // Identify session
  function sessionFromReq(req) {
    const parsed = url.parse(req.url, true);
    const sid = parsed.query && parsed.query.sid;
    if (!sid) return null;
    sessions = (nodePersist.getItem(SESSIONS_KEY) || {});
    // node-persist returns promise; we use latest in memory if present
    return sessions[sid] ? { sid, ...sessions[sid] } : null;
  }

  // Generic proxy handler factory (per request we attach agent based on session upstream)
  const proxyOptions = {
    target: TARGET_HOST,
    changeOrigin: true,
    selfHandleResponse: false, // we will let http-proxy-middleware handle response
    onProxyReq: async (proxyReq, req, res) => {
      // remove headers that reveal origin IP
      proxyReq.removeHeader('x-forwarded-for');
      proxyReq.removeHeader('forwarded');
      proxyReq.removeHeader('via');

      // attach session cookie if exists
      const parsed = url.parse(req.url, true);
      const sid = parsed.query && parsed.query.sid;
      if (sid) {
        sessions = (await nodePersist.getItem(SESSIONS_KEY)) || {};
        const s = sessions[sid];
        if (s && s.cookieString) {
          proxyReq.setHeader('cookie', s.cookieString);
        } else {
          proxyReq.removeHeader('cookie');
        }
      } else {
        proxyReq.removeHeader('cookie');
      }
    },
    onProxyRes: async (proxyRes, req, res) => {
      // Capture Set-Cookie headers and store them per session
      const parsed = url.parse(req.url, true);
      const sid = parsed.query && parsed.query.sid;
      if (!sid) return;

      const setCookie = proxyRes.headers['set-cookie'];
      if (setCookie) {
        sessions = (await nodePersist.getItem(SESSIONS_KEY)) || {};
        const s = sessions[sid];
        if (s) {
          // join cookies into a single cookie string
          s.cookieString = Array.isArray(setCookie) ? setCookie.map(c => c.split(';')[0]).join('; ') : String(setCookie).split(';')[0];
          s.lastUpdated = new Date().toISOString();
          sessions[sid] = s;
          await nodePersist.setItem(SESSIONS_KEY, sessions);
          console.log(`[session:${sid}] saved cookies:`, s.cookieString);
        }
      }
    },
    onError: (err, req, res) => {
      console.error('Proxy error', err && err.message);
      res.writeHead(502, { 'Content-Type': 'text/plain' });
      res.end('Bad gateway');
    }
  };

  // Middleware that injects agent per session (routing through upstream proxy)
  app.use('/', async (req, res, next) => {
    // minimal auth check: sid + token in query or token in Authorization header
    const parsed = url.parse(req.url, true);
    const sid = parsed.query && parsed.query.sid;
    const token = authFromReq(req);

    sessions = (await nodePersist.getItem(SESSIONS_KEY)) || {};
    if (!sid || !sessions[sid]) {
      return res.status(401).send('Missing or invalid sid');
    }
    const s = sessions[sid];
    if (!token || token !== s.token) return res.status(401).send('Invalid token');

    // Attach upstream agent if provided
    if (s.upstream) {
      const agent = new HttpsProxyAgent(s.upstream);
      req.agent = agent; // expose if needed
      // set agent into proxy options for this request
      req.proxyTargetOptions = { agent };
    }

    // remove token and sid from forwarded path so LinkedIn doesn't see them
    // create a new url where query parameters token/sid are stripped
    const cleanedUrl = (() => {
      const parsed2 = url.parse(req.url, true);
      delete parsed2.query.token;
      delete parsed2.query.sid;
      // reconstruct search/query
      const qs = Object.keys(parsed2.query).length ? ('?' + new URLSearchParams(parsed2.query).toString()) : '';
      return parsed2.pathname + qs;
    })();
    req.url = cleanedUrl;

    // attach per-request agent for http-proxy-middleware through options
    // We'll create a dynamic middleware below
    next();
  });

  // Create proxy middleware as final handler (we can't pass per-request agent through global options,
  // so we build a small wrapper that sets the agent on options)
  app.use('/', async (req, res) => {
    // re-load sessions
    sessions = (await nodePersist.getItem(SESSIONS_KEY)) || {};
    const parsed = url.parse(req.url, true);
    // NOTE: sid was stripped from req.url earlier; get it from referer query fallback or header
    // We'll accept sid token via Authorization header (Bearer token) mapping to session
    const token = authFromReq(req);
    const sid = Object.keys(sessions).find(k => sessions[k].token === token);
    if (!sid) return res.status(401).send('Auth failure (sid not found)');

    const s = sessions[sid];

    // dynamic proxy options
    const opts = Object.assign({}, proxyOptions);
    if (s && s.upstream) {
      opts.agent = new HttpsProxyAgent(s.upstream);
    }

    // create and invoke middleware
    const proxy = createProxyMiddleware(opts);
    proxy(req, res);
  });

  // Start server (recommend behind nginx with TLS in production)
  app.listen(PORT, () => {
    console.log(`Reverse proxy listening on port ${PORT}. Use TLS (nginx/cert) in production.`);
  });
})();
