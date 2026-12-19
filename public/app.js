const state = {
  presets: [],
  activePresetId: '',
  activePatch: 'express',
  currentResult: null,
  currentProbes: [],
};

const els = {
  storageIndicator: document.getElementById('storageIndicator'),
  motionToggle: document.getElementById('motionToggle'),
  verdictValue: document.getElementById('verdictValue'),
  scoreBarFill: document.getElementById('scoreBarFill'),
  metricScore: document.getElementById('metricScore'),
  metricPreflight: document.getElementById('metricPreflight'),
  metricFindings: document.getElementById('metricFindings'),
  metricProbes: document.getElementById('metricProbes'),
  scenarioList: document.getElementById('scenarioList'),
  preflightSummary: document.getElementById('preflightSummary'),
  preflightReasons: document.getElementById('preflightReasons'),
  runAuditBtn: document.getElementById('runAuditBtn'),
  findingsMeta: document.getElementById('findingsMeta'),
  findingsStream: document.getElementById('findingsStream'),
  probesMeta: document.getElementById('probesMeta'),
  probeStream: document.getElementById('probeStream'),
  patchCode: document.getElementById('patchCode'),
  patchFilename: document.getElementById('patchFilename'),
  copyPatchBtn: document.getElementById('copyPatchBtn'),
  historyMeta: document.getElementById('historyMeta'),
  historyStream: document.getElementById('historyStream'),
  inputScenarioLabel: document.getElementById('inputScenarioLabel'),
  inputOrigin: document.getElementById('inputOrigin'),
  inputTargetUrl: document.getElementById('inputTargetUrl'),
  inputMethod: document.getElementById('inputMethod'),
  inputContentType: document.getElementById('inputContentType'),
  inputCredentials: document.getElementById('inputCredentials'),
  inputRequestHeaders: document.getElementById('inputRequestHeaders'),
  inputAllowOrigin: document.getElementById('inputAllowOrigin'),
  inputAllowMethods: document.getElementById('inputAllowMethods'),
  inputAllowHeaders: document.getElementById('inputAllowHeaders'),
  inputAllowCredentials: document.getElementById('inputAllowCredentials'),
  inputMaxAge: document.getElementById('inputMaxAge'),
  inputVary: document.getElementById('inputVary'),
  inputCspHeader: document.getElementById('inputCspHeader'),
};

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function populateForm(preset) {
  els.inputScenarioLabel.value = preset.label;
  els.inputOrigin.value = preset.request.origin;
  els.inputTargetUrl.value = preset.request.targetUrl;
  els.inputMethod.value = preset.request.method;
  els.inputContentType.value = preset.request.contentType;
  els.inputCredentials.value = preset.request.credentials;
  els.inputRequestHeaders.value = preset.request.requestHeaders.join(', ');
  els.inputAllowOrigin.value = preset.response.allowOrigin;
  els.inputAllowMethods.value = preset.response.allowMethods;
  els.inputAllowHeaders.value = preset.response.allowHeaders;
  els.inputAllowCredentials.value = String(preset.response.allowCredentials);
  els.inputMaxAge.value = preset.response.maxAge;
  els.inputVary.value = preset.response.vary;
  els.inputCspHeader.value = preset.cspHeader;
  state.currentProbes = preset.probes;
}

function readFormPayload() {
  return {
    presetId: state.activePresetId || 'custom',
    scenarioLabel: els.inputScenarioLabel.value.trim() || 'Custom Policy Audit',
    request: {
      origin: els.inputOrigin.value.trim(),
      targetUrl: els.inputTargetUrl.value.trim(),
      method: els.inputMethod.value,
      contentType: els.inputContentType.value.trim(),
      requestHeaders: els.inputRequestHeaders.value
        .split(',')
        .map((h) => h.trim())
        .filter(Boolean),
      credentials: els.inputCredentials.value,
    },
    response: {
      allowOrigin: els.inputAllowOrigin.value.trim(),
      allowMethods: els.inputAllowMethods.value.trim(),
      allowHeaders: els.inputAllowHeaders.value.trim(),
      allowCredentials: els.inputAllowCredentials.value === 'true',
      exposeHeaders: '',
      maxAge: els.inputMaxAge.value.trim(),
      vary: els.inputVary.value.trim(),
    },
    cspHeader: els.inputCspHeader.value.trim(),
    probes: state.currentProbes,
  };
}

function renderScenarios() {
  els.scenarioList.innerHTML = state.presets
    .map(
      (preset) => `
      <button type="button" class="scenario-item ${preset.id === state.activePresetId ? 'active' : ''}" data-preset="${escapeHtml(preset.id)}">
        <span class="scenario-title">${escapeHtml(preset.label)}</span>
        <span class="scenario-sub">${escapeHtml(preset.summary)}</span>
      </button>`
    )
    .join('');

  els.scenarioList.querySelectorAll('.scenario-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-preset');
      const preset = state.presets.find((p) => p.id === id);
      if (!preset) return;
      state.activePresetId = preset.id;
      populateForm(preset);
      renderScenarios();
      runAudit();
    });
  });
}

function renderAuditResult(result) {
  state.currentResult = result;

  els.verdictValue.textContent = result.verdict.replace(/_/g, ' ');
  els.verdictValue.className = 'verdict-value';
  if (result.verdict === 'PASS') {
    els.verdictValue.classList.add('verdict-pass');
    els.scoreBarFill.style.backgroundColor = '#047857';
  } else if (result.verdict === 'SECURITY_WARNING') {
    els.verdictValue.classList.add('verdict-warn');
    els.scoreBarFill.style.backgroundColor = '#B45309';
  } else {
    els.verdictValue.classList.add('verdict-fail');
    els.scoreBarFill.style.backgroundColor = '#C81E1E';
  }

  els.scoreBarFill.style.width = `${result.healthScore}%`;
  els.metricScore.textContent = `${result.healthScore}/100`;
  els.metricPreflight.textContent = result.preflightRequired ? 'OPTIONS sent' : 'Simple request';
  els.metricFindings.textContent = String(result.findings.length);
  els.metricProbes.textContent = `${result.probesPassed}/${result.probesTotal}`;

  if (result.preflightRequired) {
    els.preflightSummary.textContent = 'Browser sends a CORS preflight OPTIONS request before the main fetch:';
    els.preflightReasons.innerHTML = result.preflightReasons
      .map((r) => `<li>${escapeHtml(r)}</li>`)
      .join('');
  } else {
    els.preflightSummary.textContent = 'Request qualifies as a Fetch simple request. No OPTIONS preflight is triggered.';
    els.preflightReasons.innerHTML = '';
  }

  els.findingsMeta.textContent = `${result.findings.length} ${result.findings.length === 1 ? 'issue' : 'issues'}`;
  if (result.findings.length === 0) {
    els.findingsStream.innerHTML = `
      <div class="finding-row sev-pass">
        <div class="finding-top">
          <span class="finding-title">All CORS preflight and CSP hardening checks passed</span>
          <span class="finding-code">PASS / 100</span>
        </div>
        <p class="finding-fix">Origin allowlist, Vary: Origin cache isolation, preflight caching, and strict CSP directives are cleanly configured.</p>
      </div>`;
  } else {
    els.findingsStream.innerHTML = result.findings
      .map(
        (f) => `
        <article class="finding-row sev-${escapeHtml(f.severity)}">
          <div class="finding-top">
            <span class="finding-title">${escapeHtml(f.title)}</span>
            <span class="finding-code">${escapeHtml(f.category)} / ${escapeHtml(f.severity)}</span>
          </div>
          <div class="finding-cols">
            <div class="finding-col">
              <p>${escapeHtml(f.detail)}</p>
              <div class="finding-error">${escapeHtml(f.browserError)}</div>
            </div>
            <div class="finding-col">
              <p class="finding-fix"><strong>Recommended fix:</strong> ${escapeHtml(f.remediation)}</p>
            </div>
          </div>
        </article>`
      )
      .join('');
  }

  els.probesMeta.textContent = `${result.probesPassed} of ${result.probesTotal} allowed`;
  els.probeStream.innerHTML = result.probeResults
    .map(
      (p) => `
      <div class="probe-row ${p.allowed ? '' : 'blocked'}">
        <div>
          <div class="probe-name">${escapeHtml(p.label)} (${escapeHtml(p.type)})</div>
          <div class="probe-url">${escapeHtml(p.url)}</div>
        </div>
        <div class="probe-directive">
          <strong>${escapeHtml(p.effectiveDirective)}</strong>: ${escapeHtml(p.reason)}
        </div>
        <div class="probe-status">${p.allowed ? 'Allowed' : 'Blocked by CSP'}</div>
      </div>`
    )
    .join('');

  renderPatch();
}

function renderPatch() {
  if (!state.currentResult) return;
  const filenames = {
    express: 'cors-csp-middleware.js',
    nginx: 'nginx-security-headers.conf',
    traefik: 'traefik-cors-csp.yml',
  };
  els.patchFilename.textContent = filenames[state.activePatch] || 'headers.conf';
  els.patchCode.textContent = state.currentResult.patches[state.activePatch] || '';
}

async function loadHistory() {
  const res = await fetch('/api/history');
  if (!res.ok) return;
  const data = await res.json();
  els.storageIndicator.textContent = `Storage: ${data.storageMode}`;
  const audits = data.audits || [];
  els.historyMeta.textContent = `${audits.length} records`;

  if (audits.length === 0) {
    els.historyStream.innerHTML = '<div class="empty-state">No audits recorded yet.</div>';
    return;
  }

  els.historyStream.innerHTML = audits
    .map(
      (a) => `
      <div class="history-row">
        <strong>${escapeHtml(a.scenarioLabel)}</strong>
        <span class="history-verdict">${escapeHtml(a.verdict.replace(/_/g, ' '))}</span>
        <span>Score ${escapeHtml(a.healthScore)}</span>
        <span>Probes ${escapeHtml(a.probesPassed)}/${escapeHtml(a.probesTotal)}</span>
        <span>${new Date(a.createdAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</span>
      </div>`
    )
    .join('');
}

async function runAudit() {
  const payload = readFormPayload();
  const res = await fetch('/api/audit', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) return;
  const data = await res.json();
  renderAuditResult(data);
  loadHistory();
}

function bindEvents() {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-tab');
      document.querySelectorAll('.tab-btn').forEach((b) => {
        b.classList.toggle('active', b === btn);
        b.setAttribute('aria-selected', String(b === btn));
      });
      document.querySelectorAll('.tab-panel').forEach((p) => {
        p.classList.toggle('active', p.id === `panel-${target}`);
      });
    });
  });

  document.querySelectorAll('.seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.activePatch = btn.getAttribute('data-patch');
      document.querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderPatch();
    });
  });

  els.runAuditBtn.addEventListener('click', runAudit);

  els.copyPatchBtn.addEventListener('click', async () => {
    const text = els.patchCode.textContent || '';
    if (!text) return;
    await navigator.clipboard.writeText(text).catch(() => {});
    els.copyPatchBtn.textContent = 'Copied';
    setTimeout(() => {
      els.copyPatchBtn.textContent = 'Copy snippet';
    }, 1400);
  });

  els.motionToggle.addEventListener('click', () => {
    const reduced = document.body.classList.toggle('reduced-motion');
    els.motionToggle.textContent = reduced ? 'Motion: Reduced' : 'Motion: On';
    els.motionToggle.setAttribute('aria-pressed', String(reduced));
  });
}

async function init() {
  bindEvents();
  const [healthRes, presetsRes] = await Promise.all([
    fetch('/api/health'),
    fetch('/api/presets'),
  ]);
  if (healthRes.ok) {
    const health = await healthRes.json();
    els.storageIndicator.textContent = `Storage: ${health.storageMode}`;
  }
  if (presetsRes.ok) {
    const data = await presetsRes.json();
    state.presets = data.presets || [];
    if (state.presets.length > 0) {
      state.activePresetId = state.presets[0].id;
      populateForm(state.presets[0]);
      renderScenarios();
      await runAudit();
    }
  }
}

init();
