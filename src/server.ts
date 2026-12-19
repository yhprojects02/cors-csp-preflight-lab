import 'dotenv/config';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditCorsAndCsp } from './engine.js';
import { PRESET_SCENARIOS } from './presets.js';
import { AuditStore } from './store.js';
import { AuditRequest } from './types.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '../../public');

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readJsonBody(req: http.IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > 256 * 1024) {
        reject(new Error('Request body exceeds 256 KB limit.'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf-8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('Invalid JSON payload.'));
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(res: http.ServerResponse, urlPath: string): void {
  const safePath = urlPath === '/' ? '/index.html' : urlPath;
  const resolved = path.resolve(PUBLIC_DIR, `.${safePath}`);
  if (!resolved.startsWith(PUBLIC_DIR) || !fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    const indexFallback = path.join(PUBLIC_DIR, 'index.html');
    if (fs.existsSync(indexFallback)) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(fs.readFileSync(indexFallback));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not found');
    return;
  }

  const ext = path.extname(resolved).toLowerCase();
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
  });
  res.end(fs.readFileSync(resolved));
}

async function start(): Promise<void> {
  const port = Number(process.env.PORT || 8080);
  const store = new AuditStore(
    process.env.DATABASE_URL,
    process.env.DB_SCHEMA || 'cors_csp_preflight_lab'
  );
  await store.init();

  const server = http.createServer(async (req, res) => {
    const method = req.method || 'GET';
    const parsedUrl = new URL(req.url || '/', `http://localhost:${port}`);
    const pathname = parsedUrl.pathname;

    try {
      if (method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, {
          status: 'ok',
          storageMode: store.mode,
          schema: store.schema,
          engine: 'typescript-nodejs-cors-csp-preflight-lab',
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/presets') {
        sendJson(res, 200, { presets: PRESET_SCENARIOS });
        return;
      }

      if (method === 'GET' && pathname === '/api/history') {
        const audits = await store.listHistory(20);
        sendJson(res, 200, { storageMode: store.mode, audits });
        return;
      }

      if (method === 'POST' && pathname === '/api/audit') {
        const body = (await readJsonBody(req)) as Partial<AuditRequest>;
        if (!body.request || !body.response) {
          sendJson(res, 400, { error: 'Both request and response objects are required.' });
          return;
        }
        const normalized: AuditRequest = {
          presetId: body.presetId || 'custom',
          scenarioLabel: body.scenarioLabel || 'Custom Policy Audit',
          request: {
            origin: String(body.request.origin || ''),
            targetUrl: String(body.request.targetUrl || ''),
            method: String(body.request.method || 'GET'),
            contentType: String(body.request.contentType || ''),
            requestHeaders: Array.isArray(body.request.requestHeaders)
              ? body.request.requestHeaders.map(String)
              : [],
            credentials: body.request.credentials || 'same-origin',
          },
          response: {
            allowOrigin: String(body.response.allowOrigin || ''),
            allowMethods: String(body.response.allowMethods || ''),
            allowHeaders: String(body.response.allowHeaders || ''),
            allowCredentials: Boolean(body.response.allowCredentials),
            exposeHeaders: String(body.response.exposeHeaders || ''),
            maxAge: String(body.response.maxAge || ''),
            vary: String(body.response.vary || ''),
          },
          cspHeader: String(body.cspHeader || ''),
          probes: Array.isArray(body.probes) ? body.probes : [],
        };

        const result = auditCorsAndCsp(normalized);
        const saved = await store.recordAudit(normalized.presetId || 'custom', result);
        sendJson(res, 200, {
          ...result,
          storageMode: store.mode,
          recordId: saved.id,
        });
        return;
      }

      if (method === 'GET') {
        serveStatic(res, pathname);
        return;
      }

      sendJson(res, 405, { error: 'Method not allowed' });
    } catch (err) {
      sendJson(res, 400, { error: (err as Error).message });
    }
  });

  server.listen(port, '0.0.0.0', () => {
    console.log(
      `[cors-csp-preflight-lab] listening on http://0.0.0.0:${port} (storage=${store.mode}, schema=${store.schema})`
    );
  });
}

start().catch((err) => {
  console.error('[cors-csp-preflight-lab] fatal startup error:', err);
  process.exit(1);
});
