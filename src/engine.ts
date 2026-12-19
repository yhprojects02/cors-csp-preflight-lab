import {
  AuditFinding,
  AuditRequest,
  AuditResult,
  AuditVerdict,
  HeaderPatches,
  ParsedDirective,
  ProbeResourceType,
  ResourceProbeInput,
  ResourceProbeResult,
} from './types.js';

const SIMPLE_METHODS = new Set(['GET', 'HEAD', 'POST']);
const SIMPLE_CONTENT_TYPES = new Set([
  '',
  'application/x-www-form-urlencoded',
  'multipart/form-data',
  'text/plain',
]);
const SAFELISTED_HEADERS = new Set([
  'accept',
  'accept-language',
  'content-language',
  'content-type',
  'range',
]);

const RESOURCE_TO_DIRECTIVE: Record<ProbeResourceType, string> = {
  script: 'script-src',
  style: 'style-src',
  connect: 'connect-src',
  img: 'img-src',
  frame: 'frame-src',
  font: 'font-src',
};

function parseCsvLower(raw: string): string[] {
  return raw
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

function parseOrigin(urlStr: string): { origin: string; scheme: string; host: string } {
  try {
    const parsed = new URL(urlStr);
    return {
      origin: parsed.origin.toLowerCase(),
      scheme: parsed.protocol.replace(':', '').toLowerCase(),
      host: parsed.host.toLowerCase(),
    };
  } catch {
    return { origin: urlStr.trim().toLowerCase(), scheme: 'https', host: urlStr.trim().toLowerCase() };
  }
}

export function parseCspHeader(header: string): ParsedDirective[] {
  if (!header.trim()) {
    return [];
  }
  const seen = new Set<string>();
  const directives: ParsedDirective[] = [];
  for (const segment of header.split(';')) {
    const trimmed = segment.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0].toLowerCase();
    if (seen.has(name)) continue;
    seen.add(name);
    directives.push({
      name,
      sources: tokens.slice(1),
    });
  }
  return directives;
}

function matchCspSource(source: string, resourceUrl: string, pageOrigin: string): boolean {
  const token = source.trim().toLowerCase();
  if (!token || token === "'none'") return false;
  if (token === '*') {
    return resourceUrl.startsWith('http://') || resourceUrl.startsWith('https://');
  }
  if (token === "'self'") {
    return parseOrigin(resourceUrl).origin === parseOrigin(pageOrigin).origin;
  }
  if (token.endsWith(':') && !token.includes('//')) {
    return resourceUrl.toLowerCase().startsWith(token);
  }
  if (token.startsWith("'nonce-") || token.startsWith("'sha256-") || token.startsWith("'unsafe-")) {
    return false;
  }

  const target = parseOrigin(resourceUrl);
  const hasScheme = token.includes('://');
  const [schemePart, hostPathPart] = hasScheme ? token.split('://') : ['', token];
  if (hasScheme && schemePart !== target.scheme) {
    return false;
  }

  const slashIdx = hostPathPart.indexOf('/');
  const sourceHost = slashIdx === -1 ? hostPathPart : hostPathPart.slice(0, slashIdx);
  const sourcePath = slashIdx === -1 ? '' : hostPathPart.slice(slashIdx);

  let hostMatches = false;
  if (sourceHost.startsWith('*.')) {
    const suffix = sourceHost.slice(1);
    hostMatches = target.host.endsWith(suffix) && target.host.length > suffix.length;
  } else {
    hostMatches = target.host === sourceHost;
  }

  if (!hostMatches) return false;
  if (!sourcePath) return true;

  try {
    const targetPath = new URL(resourceUrl).pathname.toLowerCase();
    if (sourcePath.endsWith('/')) {
      return targetPath.startsWith(sourcePath);
    }
    return targetPath === sourcePath;
  } catch {
    return false;
  }
}

export function evaluateProbes(
  probes: ResourceProbeInput[],
  directives: ParsedDirective[],
  pageOrigin: string
): ResourceProbeResult[] {
  const map = new Map<string, string[]>();
  for (const d of directives) {
    map.set(d.name, d.sources);
  }

  return probes.map((probe) => {
    const primaryDirective = RESOURCE_TO_DIRECTIVE[probe.type];
    let effectiveDirective = primaryDirective;
    let sources = map.get(primaryDirective);

    if (!sources) {
      if (map.has('default-src')) {
        effectiveDirective = 'default-src (fallback)';
        sources = map.get('default-src');
      } else {
        return {
          type: probe.type,
          url: probe.url,
          label: probe.label,
          allowed: true,
          effectiveDirective: 'none (unrestricted)',
          matchedSource: '*',
          reason: `No ${primaryDirective} or default-src directive present; browser allows by default.`,
        };
      }
    }

    if (!sources || sources.length === 0 || sources.includes("'none'")) {
      return {
        type: probe.type,
        url: probe.url,
        label: probe.label,
        allowed: false,
        effectiveDirective,
        matchedSource: "'none'",
        reason: `Blocked by ${effectiveDirective} 'none'.`,
      };
    }

    for (const src of sources) {
      if (matchCspSource(src, probe.url, pageOrigin)) {
        return {
          type: probe.type,
          url: probe.url,
          label: probe.label,
          allowed: true,
          effectiveDirective,
          matchedSource: src,
          reason: `Matched source expression ${src} in ${effectiveDirective}.`,
        };
      }
    }

    return {
      type: probe.type,
      url: probe.url,
      label: probe.label,
      allowed: false,
      effectiveDirective,
      matchedSource: 'no match',
      reason: `Refused to load ${probe.type} from ${probe.url} because it violates ${effectiveDirective}.`,
    };
  });
}

function buildHeaderPatches(req: AuditRequest, cspDirectives: ParsedDirective[]): HeaderPatches {
  const origin = req.request.origin.trim() || 'https://app.example.com';
  const method = req.request.method.trim().toUpperCase() || 'GET';
  const methods = Array.from(new Set(['GET', 'POST', method, 'OPTIONS'])).join(', ');
  const headers = Array.from(
    new Set(['Content-Type', 'Authorization', ...req.request.requestHeaders.map((h) => h.trim()).filter(Boolean)])
  ).join(', ');
  const credentials = req.request.credentials === 'include';

  const existingConnect = cspDirectives.find((d) => d.name === 'connect-src')?.sources ?? [];
  const targetOrigin = parseOrigin(req.request.targetUrl).origin;
  const connectSources = Array.from(
    new Set(["'self'", targetOrigin, ...existingConnect.filter((s) => s !== '*' && s !== "'unsafe-inline'")])
  ).join(' ');

  const hardenedCsp = [
    "default-src 'self'",
    "script-src 'self' 'nonce-{{REQUEST_NONCE}}' 'strict-dynamic'",
    "style-src 'self' 'nonce-{{REQUEST_NONCE}}'",
    `connect-src ${connectSources}`,
    "img-src 'self' data: https:",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
    'upgrade-insecure-requests',
  ].join('; ');

  const express = `// Express / Node.js hardened CORS & CSP middleware
const ALLOWED_ORIGINS = new Set(['${origin}']);

app.use((req, res, next) => {
  const reqOrigin = req.headers.origin;
  if (reqOrigin && ALLOWED_ORIGINS.has(reqOrigin)) {
    res.setHeader('Access-Control-Allow-Origin', reqOrigin);
    res.setHeader('Vary', 'Origin');${
      credentials ? "\n    res.setHeader('Access-Control-Allow-Credentials', 'true');" : ''
    }
    res.setHeader('Access-Control-Allow-Methods', '${methods}');
    res.setHeader('Access-Control-Allow-Headers', '${headers}');
    res.setHeader('Access-Control-Max-Age', '600');
  }
  res.setHeader('Content-Security-Policy', "${hardenedCsp}");
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});`;

  const nginx = `# Nginx location block hardened CORS & CSP headers
add_header Access-Control-Allow-Origin "${origin}" always;
add_header Vary "Origin" always;${
    credentials ? '\nadd_header Access-Control-Allow-Credentials "true" always;' : ''
  }
add_header Access-Control-Allow-Methods "${methods}" always;
add_header Access-Control-Allow-Headers "${headers}" always;
add_header Access-Control-Max-Age "600" always;
add_header Content-Security-Policy "${hardenedCsp}" always;`;

  const traefik = `# Traefik / Dokploy dynamic middleware YAML
http:
  middlewares:
    secure-cors-csp:
      headers:
        accessControlAllowOriginList:
          - "${origin}"
        accessControlAllowCredentials: ${credentials ? 'true' : 'false'}
        accessControlAllowMethods: [${methods
          .split(', ')
          .map((m) => `"${m}"`)
          .join(', ')}]
        accessControlAllowHeaders: [${headers
          .split(', ')
          .map((h) => `"${h}"`)
          .join(', ')}]
        accessControlMaxAge: 600
        addVaryHeader: true
        contentSecurityPolicy: "${hardenedCsp}"`;

  return { express, nginx, traefik };
}

export function auditCorsAndCsp(input: AuditRequest): AuditResult {
  const findings: AuditFinding[] = [];
  let score = 100;

  const reqOrigin = parseOrigin(input.request.origin).origin;
  const targetOrigin = parseOrigin(input.request.targetUrl).origin;
  const isCrossOrigin = reqOrigin !== targetOrigin;
  const method = input.request.method.trim().toUpperCase();
  const baseContentType = input.request.contentType.split(';')[0].trim().toLowerCase();
  const customHeaders = input.request.requestHeaders
    .map((h) => h.trim())
    .filter((h) => h.length > 0 && !SAFELISTED_HEADERS.has(h.toLowerCase()));

  const preflightReasons: string[] = [];
  if (isCrossOrigin) {
    if (!SIMPLE_METHODS.has(method)) {
      preflightReasons.push(`Method ${method} is outside CORS simple methods (GET, HEAD, POST).`);
    }
    if (!SIMPLE_CONTENT_TYPES.has(baseContentType)) {
      preflightReasons.push(`Content-Type "${baseContentType}" triggers a preflight OPTIONS check.`);
    }
    if (customHeaders.length > 0) {
      preflightReasons.push(`Non-safelisted request headers present: ${customHeaders.join(', ')}.`);
    }
  }
  const preflightRequired = preflightReasons.length > 0;

  const allowOrigin = input.response.allowOrigin.trim();
  const allowMethods = parseCsvLower(input.response.allowMethods).map((m) => m.toUpperCase());
  const allowHeaders = parseCsvLower(input.response.allowHeaders);
  const varyTokens = parseCsvLower(input.response.vary);
  const credentialsInclude = input.request.credentials === 'include';

  let corsAllowed = true;
  let corsFailureReason = '';
  let credentialConflict = false;
  let preflightBlocked = false;

  if (isCrossOrigin) {
    if (!allowOrigin) {
      corsAllowed = false;
      preflightBlocked = preflightRequired;
      corsFailureReason = 'Missing Access-Control-Allow-Origin response header.';
      score -= 35;
      findings.push({
        id: 'CORS_MISSING_ACAO',
        category: 'CORS',
        severity: 'critical',
        title: 'Missing Access-Control-Allow-Origin header',
        detail: `Cross-origin request from ${reqOrigin} to ${targetOrigin} received no Access-Control-Allow-Origin header.`,
        browserError: `Access to fetch at '${input.request.targetUrl}' from origin '${reqOrigin}' has been blocked by CORS policy: No 'Access-Control-Allow-Origin' header is present.`,
        remediation: `Return Access-Control-Allow-Origin: ${reqOrigin} after validating against a strict server-side allowlist.`,
      });
    } else if (allowOrigin === '*' && (credentialsInclude || input.response.allowCredentials)) {
      corsAllowed = false;
      credentialConflict = true;
      corsFailureReason = 'Wildcard Access-Control-Allow-Origin (*) cannot be combined with credentials.';
      score -= 35;
      findings.push({
        id: 'CORS_WILDCARD_CREDENTIALS',
        category: 'CORS',
        severity: 'critical',
        title: 'Wildcard ACAO conflicts with credentialed fetch',
        detail: 'Fetch specification forbids Access-Control-Allow-Origin: * when credentials: "include" or Access-Control-Allow-Credentials: true is set.',
        browserError: `The value of the 'Access-Control-Allow-Origin' header in the response must not be the wildcard '*' when the request's credentials mode is 'include'.`,
        remediation: `Echo the exact allowlisted origin (${reqOrigin}), set Access-Control-Allow-Credentials: true, and append Vary: Origin.`,
      });
    } else if (allowOrigin !== '*' && allowOrigin.toLowerCase() !== reqOrigin) {
      corsAllowed = false;
      preflightBlocked = preflightRequired;
      corsFailureReason = `Access-Control-Allow-Origin (${allowOrigin}) does not match request origin (${reqOrigin}).`;
      score -= 30;
      findings.push({
        id: 'CORS_ORIGIN_MISMATCH',
        category: 'CORS',
        severity: 'critical',
        title: 'Origin mismatch in Access-Control-Allow-Origin',
        detail: `Server returned "${allowOrigin}" while the browser sent Origin "${reqOrigin}".`,
        browserError: `The 'Access-Control-Allow-Origin' header has a value '${allowOrigin}' that is not equal to the supplied origin '${reqOrigin}'.`,
        remediation: `Add ${reqOrigin} to your server origin allowlist and return it dynamically with Vary: Origin.`,
      });
    }

    if (credentialsInclude && !input.response.allowCredentials) {
      corsAllowed = false;
      credentialConflict = true;
      corsFailureReason = 'Request uses credentials: "include" but Access-Control-Allow-Credentials is not true.';
      score -= 25;
      findings.push({
        id: 'CORS_MISSING_ALLOW_CREDENTIALS',
        category: 'CORS',
        severity: 'critical',
        title: 'Missing Access-Control-Allow-Credentials: true',
        detail: 'Browser sent cookies/credentials (credentials: "include"), but server omitted Access-Control-Allow-Credentials: true.',
        browserError: `The value of the 'Access-Control-Allow-Credentials' header in the response is '' which must be 'true' when the request's credentials mode is 'include'.`,
        remediation: 'Add Access-Control-Allow-Credentials: true alongside an explicit non-wildcard Access-Control-Allow-Origin.',
      });
    }

    if (preflightRequired) {
      const methodOk =
        allowMethods.includes(method) ||
        (!credentialsInclude && allowMethods.includes('*')) ||
        SIMPLE_METHODS.has(method);
      if (!methodOk) {
        corsAllowed = false;
        preflightBlocked = true;
        corsFailureReason = `Method ${method} is not listed in Access-Control-Allow-Methods.`;
        score -= 25;
        findings.push({
          id: 'CORS_METHOD_NOT_ALLOWED',
          category: 'CORS',
          severity: 'critical',
          title: `Preflight rejects HTTP method ${method}`,
          detail: `OPTIONS response allowed [${allowMethods.join(', ') || 'none'}], which omits ${method}.`,
          browserError: `Method ${method} is not allowed by Access-Control-Allow-Methods in preflight response.`,
          remediation: `Include ${method} in Access-Control-Allow-Methods on OPTIONS responses.`,
        });
      }

      const missingHeaders = customHeaders.filter((h) => {
        const low = h.toLowerCase();
        if (allowHeaders.includes(low)) return false;
        if (allowHeaders.includes('*') && !credentialsInclude && low !== 'authorization') return false;
        return true;
      });
      if (missingHeaders.length > 0) {
        corsAllowed = false;
        preflightBlocked = true;
        corsFailureReason = `Headers [${missingHeaders.join(', ')}] blocked by Access-Control-Allow-Headers.`;
        score -= 25;
        findings.push({
          id: 'CORS_HEADERS_NOT_ALLOWED',
          category: 'CORS',
          severity: 'critical',
          title: `Preflight blocks request headers: ${missingHeaders.join(', ')}`,
          detail: `Note that Fetch spec never covers Authorization under wildcard "*", and custom headers must be listed explicitly.`,
          browserError: `Request header field ${missingHeaders[0]} is not allowed by Access-Control-Allow-Headers in preflight response.`,
          remediation: `Add ${missingHeaders.join(', ')} to Access-Control-Allow-Headers.`,
        });
      }

      const maxAgeNum = Number(input.response.maxAge);
      if (!input.response.maxAge.trim() || Number.isNaN(maxAgeNum) || maxAgeNum <= 0) {
        score -= 6;
        findings.push({
          id: 'CORS_NO_PREFLIGHT_CACHE',
          category: 'CACHE',
          severity: 'medium',
          title: 'Preflight OPTIONS responses are not cached',
          detail: 'Missing or zero Access-Control-Max-Age forces an extra OPTIONS round-trip before every API call.',
          browserError: 'No console error, but p95 API latency doubles under cross-origin traffic.',
          remediation: 'Set Access-Control-Max-Age: 600 (10 minutes) to cache preflight results safely.',
        });
      }
    }

    if (allowOrigin && allowOrigin !== '*' && !varyTokens.includes('origin')) {
      score -= 15;
      findings.push({
        id: 'CACHE_MISSING_VARY_ORIGIN',
        category: 'CACHE',
        severity: 'high',
        title: 'Missing Vary: Origin risks CDN cache poisoning',
        detail: `Dynamic Access-Control-Allow-Origin (${allowOrigin}) without Vary: Origin allows CDNs to serve one origin's CORS header to other tenants.`,
        browserError: 'Intermittent CORS failures across subdomains when Cloudflare/CloudFront serves a cached response.',
        remediation: 'Always append Vary: Origin whenever Access-Control-Allow-Origin is dynamically echoed.',
      });
    }
  }

  const cspDirectives = parseCspHeader(input.cspHeader);
  const directiveMap = new Map<string, string[]>();
  for (const d of cspDirectives) {
    directiveMap.set(d.name, d.sources);
  }

  if (cspDirectives.length === 0) {
    score -= 20;
    findings.push({
      id: 'CSP_MISSING_HEADER',
      category: 'CSP',
      severity: 'high',
      title: 'Content-Security-Policy header is missing',
      detail: 'Without CSP, browsers allow inline scripts and arbitrary third-party endpoints, magnifying XSS impact.',
      browserError: 'No blocking error; XSS payloads execute unrestricted.',
      remediation: "Deploy a baseline Content-Security-Policy with default-src 'self', object-src 'none', and frame-ancestors 'none'.",
    });
  } else {
    const scriptSources = directiveMap.get('script-src') ?? directiveMap.get('default-src') ?? [];
    if (scriptSources.includes("'unsafe-inline'")) {
      score -= 16;
      findings.push({
        id: 'CSP_UNSAFE_INLINE_SCRIPT',
        category: 'CSP',
        severity: 'high',
        title: "script-src permits 'unsafe-inline'",
        detail: "Allowing 'unsafe-inline' in script-src neutralizes primary XSS script-injection protection.",
        browserError: 'Security audit warning: inline <script> blocks and event handlers are allowed.',
        remediation: "Replace 'unsafe-inline' with per-request cryptographic nonces ('nonce-...') and 'strict-dynamic'.",
      });
    }
    if (scriptSources.includes("'unsafe-eval'")) {
      score -= 14;
      findings.push({
        id: 'CSP_UNSAFE_EVAL',
        category: 'CSP',
        severity: 'high',
        title: "script-src permits 'unsafe-eval'",
        detail: "Allowing 'unsafe-eval' enables eval(), new Function(), and string-based setTimeout execution.",
        browserError: 'Security audit warning: dynamic string evaluation is enabled.',
        remediation: "Remove 'unsafe-eval' and pre-compile templates or bundles at build time.",
      });
    }
    if (!directiveMap.has('object-src')) {
      score -= 8;
      findings.push({
        id: 'CSP_MISSING_OBJECT_SRC',
        category: 'CSP',
        severity: 'medium',
        title: "Missing object-src 'none' directive",
        detail: 'Legacy plugin elements (<object>, <embed>) can bypass script-src restrictions when object-src is unset.',
        browserError: 'Security hardening gap: plugin execution not explicitly disabled.',
        remediation: "Add object-src 'none' to disable plugin-based XSS vectors.",
      });
    }
    if (!directiveMap.has('frame-ancestors')) {
      score -= 10;
      findings.push({
        id: 'CSP_MISSING_FRAME_ANCESTORS',
        category: 'CSP',
        severity: 'medium',
        title: 'Missing frame-ancestors clickjacking protection',
        detail: 'Without frame-ancestors, external origins can embed your dashboard in an invisible iframe.',
        browserError: 'Clickjacking exposure: page may be framed by third-party domains.',
        remediation: "Set frame-ancestors 'none' (or restrict to trusted internal portals).",
      });
    }
  }

  const probeResults = evaluateProbes(input.probes, cspDirectives, reqOrigin);
  const probesPassed = probeResults.filter((p) => p.allowed).length;
  const probesTotal = probeResults.length;
  const blockedProbes = probeResults.filter((p) => !p.allowed);
  if (blockedProbes.length > 0) {
    score -= Math.min(18, blockedProbes.length * 6);
  }

  const clampedScore = Math.max(0, Math.min(100, score));

  let verdict: AuditVerdict = 'PASS';
  if (credentialConflict) {
    verdict = 'CREDENTIAL_CONFLICT';
  } else if (!corsAllowed || preflightBlocked) {
    verdict = 'PREFLIGHT_BLOCKED';
  } else if (findings.length > 0 || blockedProbes.length > 0) {
    verdict = 'SECURITY_WARNING';
  }

  return {
    scenarioLabel: input.scenarioLabel,
    verdict,
    healthScore: clampedScore,
    preflightRequired,
    preflightReasons,
    corsAllowed,
    corsFailureReason,
    findings,
    cspDirectives,
    probeResults,
    probesPassed,
    probesTotal,
    patches: buildHeaderPatches(input, cspDirectives),
  };
}
