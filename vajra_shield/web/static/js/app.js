/**
 * VAJRA-SHIELD-NEXT — Web UI Controller
 * Zero-dependency accessible JavaScript client for security operations.
 */

(function () {
  'use strict';

  // Application State
  const state = {
    authToken: sessionStorage.getItem('vajra_token') || null,
    user: JSON.parse(sessionStorage.getItem('vajra_user') || 'null'),
    telemetryTimer: null,
  };

  // DOM Elements
  const elements = {
    statHealth: document.getElementById('stat-health'),
    statEvents: document.getElementById('stat-events'),
    statAlerts: document.getElementById('stat-alerts'),
    statQuarantine: document.getElementById('stat-quarantine'),
    statAudit: document.getElementById('stat-audit'),
    alertsTableBody: document.getElementById('alerts-table-body'),
    quarantineList: document.getElementById('quarantine-list'),
    formIngest: document.getElementById('form-event-ingest'),
    ingestFormat: document.getElementById('ingest-format-select'),
    ingestPayload: document.getElementById('ingest-payload-text'),
    ingestFeedback: document.getElementById('ingest-feedback'),
    btnRefreshAlerts: document.getElementById('btn-refresh-alerts'),
    btnRefreshQuarantine: document.getElementById('btn-refresh-quarantine'),
    btnVerifyAudit: document.getElementById('btn-verify-audit'),
    auditVerifyResult: document.getElementById('audit-verify-result'),
    btnAuthAction: document.getElementById('btn-auth-action'),
    userDisplay: document.getElementById('user-display'),
    modalAuth: document.getElementById('modal-auth'),
    formLogin: document.getElementById('form-login'),
    loginUsername: document.getElementById('login-username'),
    loginPassword: document.getElementById('login-password'),
    loginErrorMsg: document.getElementById('login-error-msg'),
    btnModalClose: document.getElementById('btn-modal-close'),
  };

  // Helpers
  function getAuthHeaders() {
    const headers = { 'Content-Type': 'application/json' };
    if (state.authToken) {
      headers['Authorization'] = `Bearer ${state.authToken}`;
    }
    return headers;
  }

  function renderAuthStatus() {
    if (state.authToken && state.user) {
      elements.userDisplay.textContent = `${state.user.username} (${state.user.role.toUpperCase()})`;
      elements.btnAuthAction.textContent = 'Log Out';
    } else {
      elements.userDisplay.textContent = 'Not authenticated';
      elements.btnAuthAction.textContent = 'Log In';
    }
  }

  // API Client Methods
  async function fetchHealthTelemetry() {
    try {
      const res = await fetch('/api/v1/health');
      if (!res.ok) return;
      const data = await res.json();
      elements.statHealth.textContent = data.status || 'ONLINE';
      elements.statEvents.textContent = data.total_events || 0;
      elements.statAlerts.textContent = data.total_alerts || 0;
      elements.statQuarantine.textContent = data.quarantined_ips || 0;
    } catch (err) {
      console.warn('Telemetry fetch error:', err);
    }
  }

  async function fetchAlerts() {
    if (!state.authToken) {
      elements.alertsTableBody.innerHTML = `
        <tr><td colspan="6" class="text-center text-muted">Authentication required to view live alerts.</td></tr>
      `;
      return;
    }
    try {
      const res = await fetch('/api/v1/alerts', { headers: getAuthHeaders() });
      if (!res.ok) {
        elements.alertsTableBody.innerHTML = `
          <tr><td colspan="6" class="text-center text-muted">Access forbidden or session expired.</td></tr>
        `;
        return;
      }
      const alerts = await res.json();
      if (!alerts || alerts.length === 0) {
        elements.alertsTableBody.innerHTML = `
          <tr><td colspan="6" class="text-center text-muted">No active threat alerts.</td></tr>
        `;
        return;
      }

      elements.alertsTableBody.innerHTML = alerts.map(a => {
        const sevClass = a.severity === 'CRITICAL' ? 'status-critical' : (a.severity === 'HIGH' ? 'status-danger' : 'status-warn');
        return `
          <tr>
            <td><strong class="${sevClass}">${escapeHtml(a.severity)}</strong></td>
            <td><strong>${escapeHtml(a.title)}</strong><br><small class="text-muted">Rule: ${escapeHtml(a.rule_id)}</small></td>
            <td><code>${escapeHtml(a.mitre_technique || 'N/A')}</code></td>
            <td><code>${escapeHtml(a.source_ip || 'N/A')}</code></td>
            <td><span class="badge badge-sec">${escapeHtml(a.status)}</span></td>
            <td>
              <button class="btn btn-sm btn-outline btn-triage" data-id="${a.id}" data-action="RESOLVED" type="button">Resolve</button>
            </td>
          </tr>
        `;
      }).join('');

      // Attach triage listeners
      document.querySelectorAll('.btn-triage').forEach(btn => {
        btn.addEventListener('click', async (e) => {
          const alertId = e.target.getAttribute('data-id');
          await triageAlert(alertId, 'RESOLVED');
        });
      });
    } catch (err) {
      console.error('Failed to load alerts:', err);
    }
  }

  async function triageAlert(alertId, newStatus) {
    try {
      const res = await fetch(`/api/v1/alerts/${alertId}/triage`, {
        method: 'POST',
        headers: getAuthHeaders(),
        body: JSON.stringify({ status: newStatus }),
      });
      if (res.ok) {
        fetchAlerts();
      } else {
        alert('Triage update failed: check permissions.');
      }
    } catch (err) {
      console.error('Triage error:', err);
    }
  }

  async function fetchQuarantine() {
    if (!state.authToken) {
      elements.quarantineList.innerHTML = `<li class="text-muted">Log in to view quarantine registry.</li>`;
      return;
    }
    try {
      const res = await fetch('/api/v1/quarantine', { headers: getAuthHeaders() });
      if (!res.ok) return;
      const list = await res.json();
      if (!list || list.length === 0) {
        elements.quarantineList.innerHTML = `<li class="text-muted">No hosts actively quarantined.</li>`;
        return;
      }
      elements.quarantineList.innerHTML = list.map(q => `
        <li>
          <strong><code>${escapeHtml(q.ip_address)}</code></strong><br>
          <span class="text-sm">${escapeHtml(q.reason)}</span><br>
          <small class="text-muted">Expires: ${escapeHtml(q.expires_at)}</small>
        </li>
      `).join('');
    } catch (err) {
      console.error('Failed to fetch quarantine:', err);
    }
  }

  async function runAuditCheck() {
    if (!state.authToken) {
      elements.auditVerifyResult.textContent = 'Auditor authentication required.';
      return;
    }
    elements.auditVerifyResult.textContent = 'Verifying cryptographic SHA-256 chain...';
    try {
      const res = await fetch('/api/v1/audit/verify', { headers: getAuthHeaders() });
      const data = await res.json();
      if (res.ok && data.chain_valid) {
        elements.statAudit.textContent = 'VERIFIED';
        elements.statAudit.className = 'metric-value status-ok';
        elements.auditVerifyResult.innerHTML = `
          <strong class="status-ok">Chain Integrity: 100% VALID</strong><br>
          Records checked: ${data.total_records}<br>
          Tip Hash: <code>${data.tip_hash.substring(0, 16)}...</code><br>
          Tampering: ZERO DETECTED
        `;
      } else {
        elements.statAudit.textContent = 'CORRUPTED';
        elements.statAudit.className = 'metric-value status-danger';
        elements.auditVerifyResult.innerHTML = `
          <strong class="status-danger">Chain Discrepancy Detected!</strong><br>
          ${escapeHtml(data.message || data.error)}
        `;
      }
    } catch (err) {
      elements.auditVerifyResult.textContent = `Audit check error: ${err.message}`;
    }
  }

  function escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  // Event Handlers
  elements.btnAuthAction.addEventListener('click', () => {
    if (state.authToken) {
      // Logout
      fetch('/api/v1/auth/logout', { method: 'POST', headers: getAuthHeaders() }).catch(() => {});
      sessionStorage.removeItem('vajra_token');
      sessionStorage.removeItem('vajra_user');
      state.authToken = null;
      state.user = null;
      renderAuthStatus();
      fetchAlerts();
      fetchQuarantine();
    } else {
      elements.loginErrorMsg.textContent = '';
      elements.modalAuth.showModal();
    }
  });

  elements.btnModalClose.addEventListener('click', () => {
    elements.modalAuth.close();
  });

  elements.formLogin.addEventListener('submit', async (e) => {
    e.preventDefault();
    elements.loginErrorMsg.textContent = '';
    const username = elements.loginUsername.value.trim();
    const password = elements.loginPassword.value;

    try {
      const res = await fetch('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
      if (!res.ok) {
        elements.loginErrorMsg.textContent = data.error || 'Authentication failed.';
        return;
      }

      state.authToken = data.token;
      state.user = data.user;
      sessionStorage.setItem('vajra_token', data.token);
      sessionStorage.setItem('vajra_user', JSON.stringify(data.user));

      elements.modalAuth.close();
      elements.formLogin.reset();
      renderAuthStatus();
      fetchHealthTelemetry();
      fetchAlerts();
      fetchQuarantine();
    } catch (err) {
      elements.loginErrorMsg.textContent = `Login error: ${err.message}`;
    }
  });

  elements.formIngest.addEventListener('submit', async (e) => {
    e.preventDefault();
    elements.ingestFeedback.textContent = 'Processing event...';
    elements.ingestFeedback.className = 'feedback-msg';

    const fmt = elements.ingestFormat.value;
    const payloadRaw = elements.ingestPayload.value.trim();

    try {
      let bodyData = payloadRaw;
      if (fmt === 'json') {
        try {
          bodyData = JSON.parse(payloadRaw);
        } catch {
          elements.ingestFeedback.textContent = 'Invalid JSON syntax.';
          elements.ingestFeedback.className = 'feedback-error';
          return;
        }
      }

      const res = await fetch('/api/v1/events/ingest', {
        method: 'POST',
        headers: getAuthHeaders(),
        body: JSON.stringify(bodyData),
      });
      const data = await res.json();
      if (!res.ok) {
        elements.ingestFeedback.textContent = data.error || 'Ingestion failed.';
        elements.ingestFeedback.className = 'feedback-error';
        return;
      }

      elements.ingestFeedback.textContent = `Event ingested. Triggered alerts: ${data.alerts_triggered}`;
      fetchHealthTelemetry();
      fetchAlerts();
      fetchQuarantine();
    } catch (err) {
      elements.ingestFeedback.textContent = `Error: ${err.message}`;
      elements.ingestFeedback.className = 'feedback-error';
    }
  });

  elements.btnRefreshAlerts.addEventListener('click', fetchAlerts);
  elements.btnRefreshQuarantine.addEventListener('click', fetchQuarantine);
  elements.btnVerifyAudit.addEventListener('click', runAuditCheck);

  // Initialize
  renderAuthStatus();
  fetchHealthTelemetry();
  fetchAlerts();
  fetchQuarantine();

  // Periodic Telemetry Refresh (every 10 seconds)
  state.telemetryTimer = setInterval(fetchHealthTelemetry, 10000);
})();
