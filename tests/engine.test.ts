import test from 'node:test';
import assert from 'node:assert/strict';
import { auditCorsAndCsp, parseCspHeader } from '../src/engine.js';
import { PRESET_SCENARIOS } from '../src/presets.js';

test('simple cross-origin GET with safelisted headers skips preflight', () => {
  const result = auditCorsAndCsp({
    scenarioLabel: 'Simple public catalog fetch',
    request: {
      origin: 'https://shop.example.com',
      targetUrl: 'https://api.example.com/v1/catalog',
      method: 'GET',
      contentType: 'text/plain',
      requestHeaders: ['Accept'],
      credentials: 'omit',
    },
    response: {
      allowOrigin: 'https://shop.example.com',
      allowMethods: 'GET',
      allowHeaders: '',
      allowCredentials: false,
      exposeHeaders: '',
      maxAge: '',
      vary: 'Origin',
    },
    cspHeader:
      "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
    probes: [],
  });

  assert.equal(result.preflightRequired, false);
  assert.equal(result.corsAllowed, true);
  assert.equal(result.verdict, 'PASS');
  assert.equal(result.healthScore, 100);
});

test('application/json POST with Authorization triggers preflight and flags wildcard+credentials conflict', () => {
  const preset = PRESET_SCENARIOS[0];
  const result = auditCorsAndCsp({
    presetId: preset.id,
    scenarioLabel: preset.label,
    request: preset.request,
    response: preset.response,
    cspHeader: preset.cspHeader,
    probes: preset.probes,
  });

  assert.equal(result.preflightRequired, true);
  assert.equal(result.corsAllowed, false);
  assert.equal(result.verdict, 'CREDENTIAL_CONFLICT');
  assert.ok(result.findings.some((f) => f.id === 'CORS_WILDCARD_CREDENTIALS'));
  assert.ok(result.findings.some((f) => f.id === 'CSP_UNSAFE_INLINE_SCRIPT'));
});

test('dynamic ACAO without Vary: Origin flags CDN cache poisoning', () => {
  const preset = PRESET_SCENARIOS[1];
  const result = auditCorsAndCsp({
    presetId: preset.id,
    scenarioLabel: preset.label,
    request: preset.request,
    response: preset.response,
    cspHeader: preset.cspHeader,
    probes: preset.probes,
  });

  assert.equal(result.corsAllowed, true);
  assert.ok(result.findings.some((f) => f.id === 'CACHE_MISSING_VARY_ORIGIN'));
  assert.ok(result.findings.some((f) => f.id === 'CSP_UNSAFE_EVAL'));
});

test('missing custom header in Access-Control-Allow-Headers blocks preflight', () => {
  const preset = PRESET_SCENARIOS[2];
  const result = auditCorsAndCsp({
    presetId: preset.id,
    scenarioLabel: preset.label,
    request: preset.request,
    response: preset.response,
    cspHeader: preset.cspHeader,
    probes: preset.probes,
  });

  assert.equal(result.preflightRequired, true);
  assert.equal(result.corsAllowed, false);
  assert.equal(result.verdict, 'PREFLIGHT_BLOCKED');
  assert.ok(result.findings.some((f) => f.id === 'CORS_HEADERS_NOT_ALLOWED'));
});

test('CSP resource probe falls back to default-src and enforces frame-src none', () => {
  const preset = PRESET_SCENARIOS[2];
  const result = auditCorsAndCsp({
    presetId: preset.id,
    scenarioLabel: preset.label,
    request: preset.request,
    response: preset.response,
    cspHeader: preset.cspHeader,
    probes: preset.probes,
  });

  assert.equal(result.probesTotal, 3);
  assert.equal(result.probesPassed, 1);
  const fpxProbe = result.probeResults.find((p) => p.type === 'frame');
  assert.ok(fpxProbe);
  assert.equal(fpxProbe.allowed, false);
  assert.equal(fpxProbe.effectiveDirective, 'frame-src');
});

test('hardened zero-trust fintech preset scores 100 and passes all probes', () => {
  const preset = PRESET_SCENARIOS[3];
  const result = auditCorsAndCsp({
    presetId: preset.id,
    scenarioLabel: preset.label,
    request: preset.request,
    response: preset.response,
    cspHeader: preset.cspHeader,
    probes: preset.probes,
  });

  assert.equal(result.verdict, 'PASS');
  assert.equal(result.healthScore, 100);
  assert.equal(result.findings.length, 0);
  assert.equal(result.probesPassed, result.probesTotal);
});

test('parseCspHeader deduplicates repeated directives per W3C spec', () => {
  const directives = parseCspHeader(
    "default-src 'self'; script-src 'self'; script-src https://evil.example.com"
  );
  assert.equal(directives.length, 2);
  assert.deepEqual(directives[1].sources, ["'self'"]);
});

test('patch generator produces Express, Nginx, and Traefik snippets with Vary: Origin', () => {
  const preset = PRESET_SCENARIOS[0];
  const result = auditCorsAndCsp({
    presetId: preset.id,
    scenarioLabel: preset.label,
    request: preset.request,
    response: preset.response,
    cspHeader: preset.cspHeader,
    probes: preset.probes,
  });

  assert.ok(result.patches.express.includes("res.setHeader('Vary', 'Origin')"));
  assert.ok(result.patches.nginx.includes('add_header Vary "Origin" always;'));
  assert.ok(result.patches.traefik.includes('addVaryHeader: true'));
});
