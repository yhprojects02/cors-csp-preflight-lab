export type CredentialsMode = 'omit' | 'same-origin' | 'include';

export type Severity = 'critical' | 'high' | 'medium' | 'info';

export type AuditVerdict =
  | 'PASS'
  | 'PREFLIGHT_BLOCKED'
  | 'CREDENTIAL_CONFLICT'
  | 'SECURITY_WARNING';

export type ProbeResourceType =
  | 'script'
  | 'style'
  | 'connect'
  | 'img'
  | 'frame'
  | 'font';

export interface CorsRequestConfig {
  origin: string;
  targetUrl: string;
  method: string;
  contentType: string;
  requestHeaders: string[];
  credentials: CredentialsMode;
}

export interface CorsResponseHeaders {
  allowOrigin: string;
  allowMethods: string;
  allowHeaders: string;
  allowCredentials: boolean;
  exposeHeaders: string;
  maxAge: string;
  vary: string;
}

export interface ResourceProbeInput {
  type: ProbeResourceType;
  url: string;
  label: string;
}

export interface AuditRequest {
  presetId?: string;
  scenarioLabel: string;
  request: CorsRequestConfig;
  response: CorsResponseHeaders;
  cspHeader: string;
  probes: ResourceProbeInput[];
}

export interface AuditFinding {
  id: string;
  category: 'CORS' | 'CSP' | 'CACHE';
  severity: Severity;
  title: string;
  detail: string;
  browserError: string;
  remediation: string;
}

export interface ResourceProbeResult {
  type: ProbeResourceType;
  url: string;
  label: string;
  allowed: boolean;
  effectiveDirective: string;
  matchedSource: string;
  reason: string;
}

export interface ParsedDirective {
  name: string;
  sources: string[];
}

export interface HeaderPatches {
  express: string;
  nginx: string;
  traefik: string;
}

export interface AuditResult {
  scenarioLabel: string;
  verdict: AuditVerdict;
  healthScore: number;
  preflightRequired: boolean;
  preflightReasons: string[];
  corsAllowed: boolean;
  corsFailureReason: string;
  findings: AuditFinding[];
  cspDirectives: ParsedDirective[];
  probeResults: ResourceProbeResult[];
  probesPassed: number;
  probesTotal: number;
  patches: HeaderPatches;
}

export interface PresetScenario {
  id: string;
  label: string;
  summary: string;
  request: CorsRequestConfig;
  response: CorsResponseHeaders;
  cspHeader: string;
  probes: ResourceProbeInput[];
}

export interface StoredAuditRecord {
  id: number;
  presetId: string;
  scenarioLabel: string;
  verdict: AuditVerdict;
  healthScore: number;
  preflightRequired: boolean;
  findingCount: number;
  probesPassed: number;
  probesTotal: number;
  createdAt: string;
}
