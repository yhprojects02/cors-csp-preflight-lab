import { PresetScenario } from './types.js';

export const PRESET_SCENARIOS: PresetScenario[] = [
  {
    id: 'spa-cookie-wildcard',
    label: 'SPA + Cookie Auth Wildcard Crash',
    summary:
      'Credentials mode "include" hits Access-Control-Allow-Origin: * while Authorization header triggers preflight and CSP allows unsafe-inline.',
    request: {
      origin: 'https://portal.easyflowtech.com',
      targetUrl: 'https://api.easyflowtech.com/v2/invoices/submit',
      method: 'POST',
      contentType: 'application/json',
      requestHeaders: ['Authorization', 'X-Tenant-Id'],
      credentials: 'include',
    },
    response: {
      allowOrigin: '*',
      allowMethods: 'GET, POST, OPTIONS',
      allowHeaders: '*',
      allowCredentials: true,
      exposeHeaders: 'X-Request-Id',
      maxAge: '',
      vary: '',
    },
    cspHeader:
      "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; connect-src 'self' https://api.easyflowtech.com; img-src 'self' data:",
    probes: [
      {
        type: 'connect',
        url: 'https://api.easyflowtech.com/v2/invoices/submit',
        label: 'Invoice submission API',
      },
      {
        type: 'script',
        url: 'https://cdn.jsdelivr.net/npm/chart.js',
        label: 'Chart.js CDN bundle',
      },
      {
        type: 'connect',
        url: 'https://api.myinvois.hasil.gov.my/connect/token',
        label: 'LHDN MyInvois OAuth endpoint',
      },
    ],
  },
  {
    id: 'cdn-vary-poison',
    label: 'CDN Cache Poisoning (Missing Vary)',
    summary:
      'API echoes a valid origin with credentials, but omits Vary: Origin and frame-ancestors, risking cross-tenant CDN header leaks.',
    request: {
      origin: 'https://sg-ops.easyflowtech.com',
      targetUrl: 'https://api.easyflowtech.com/v2/settlements',
      method: 'PUT',
      contentType: 'application/json',
      requestHeaders: ['X-Idempotency-Key'],
      credentials: 'include',
    },
    response: {
      allowOrigin: 'https://sg-ops.easyflowtech.com',
      allowMethods: 'GET, POST, PUT, OPTIONS',
      allowHeaders: 'Content-Type, X-Idempotency-Key',
      allowCredentials: true,
      exposeHeaders: 'ETag',
      maxAge: '0',
      vary: 'Accept-Encoding',
    },
    cspHeader:
      "default-src 'self'; script-src 'self' 'unsafe-eval'; connect-src 'self' https://api.easyflowtech.com; img-src 'self' https:",
    probes: [
      {
        type: 'connect',
        url: 'https://api.easyflowtech.com/v2/settlements',
        label: 'SG settlement API',
      },
      {
        type: 'script',
        url: 'https://sg-ops.easyflowtech.com/assets/app.js',
        label: 'First-party bundle',
      },
      {
        type: 'frame',
        url: 'https://checkout.stripe.com/pay/cs_live_demo',
        label: 'Stripe Checkout iframe',
      },
    ],
  },
  {
    id: 'payment-widget-csp',
    label: 'Payment Gateway Preflight & CSP Block',
    summary:
      'Custom X-Idempotency-Key header is omitted from Allow-Headers while strict CSP blocks FPX checkout iframe and telemetry beacon.',
    request: {
      origin: 'https://billing.easyflowtech.com',
      targetUrl: 'https://pay-api.easyflowtech.com/v1/fpx/initiate',
      method: 'POST',
      contentType: 'application/json',
      requestHeaders: ['X-Idempotency-Key', 'X-Signature'],
      credentials: 'same-origin',
    },
    response: {
      allowOrigin: 'https://billing.easyflowtech.com',
      allowMethods: 'GET, POST, OPTIONS',
      allowHeaders: 'Content-Type, Authorization',
      allowCredentials: false,
      exposeHeaders: '',
      maxAge: '600',
      vary: 'Origin',
    },
    cspHeader:
      "default-src 'self'; script-src 'self'; connect-src 'self' https://pay-api.easyflowtech.com; frame-src 'none'; object-src 'none'; frame-ancestors 'none'",
    probes: [
      {
        type: 'connect',
        url: 'https://pay-api.easyflowtech.com/v1/fpx/initiate',
        label: 'FPX payment initiate API',
      },
      {
        type: 'frame',
        url: 'https://fpx.paynet.my/checkout',
        label: 'PayNet FPX redirect frame',
      },
      {
        type: 'script',
        url: 'https://js.stripe.com/v3/',
        label: 'Stripe Elements JS SDK',
      },
    ],
  },
  {
    id: 'fintech-zero-trust',
    label: 'Hardened Zero-Trust Fintech Gateway',
    summary:
      'Exact allowlisted origin, Vary: Origin, 10-minute preflight cache, nonce-ready strict CSP, and all declared resources cleanly permitted.',
    request: {
      origin: 'https://vault.easyflowtech.com',
      targetUrl: 'https://ledger-api.easyflowtech.com/v3/transfers',
      method: 'POST',
      contentType: 'application/json',
      requestHeaders: ['Authorization', 'X-Idempotency-Key'],
      credentials: 'include',
    },
    response: {
      allowOrigin: 'https://vault.easyflowtech.com',
      allowMethods: 'GET, POST, OPTIONS',
      allowHeaders: 'Content-Type, Authorization, X-Idempotency-Key',
      allowCredentials: true,
      exposeHeaders: 'X-Trace-Id',
      maxAge: '600',
      vary: 'Origin',
    },
    cspHeader:
      "default-src 'self'; script-src 'self' https://vault.easyflowtech.com; style-src 'self'; connect-src 'self' https://ledger-api.easyflowtech.com; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests",
    probes: [
      {
        type: 'connect',
        url: 'https://ledger-api.easyflowtech.com/v3/transfers',
        label: 'Ledger transfer API',
      },
      {
        type: 'script',
        url: 'https://vault.easyflowtech.com/static/vault.js',
        label: 'First-party vault script',
      },
      {
        type: 'style',
        url: 'https://vault.easyflowtech.com/static/vault.css',
        label: 'First-party stylesheet',
      },
    ],
  },
];
