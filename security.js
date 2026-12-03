// Security Center view: Audit integrity, encryption/key info, sessions, login/failed/access/download events, encrypted DB backup & restore
import { apiRequest } from '../api.js';
import { state } from '../state.js';
import { beginnerGuideBanner, escapeHtml, formatDate, toast } from '../ui.js';

export async function renderSecurityView(container) {
  container.innerHTML = '<div class="card"><p class="muted">Loading Security Center...</p></div>';
  try {
    const sec = await apiRequest('/api/security/overview');
    const audit = sec.audit_integrity;
    const isAdmin = state.user?.role === 'Administrator';

    container.innerHTML = `
      ${beginnerGuideBanner(
        state.uiMode,
        'Security Center',
        'Monitor authentication, failed logins, active sessions, case access changes, report downloads, tamper-evident audit integrity, and encrypted database backups.'
      )}

      <div class="grid-3">
        <div class="stat-card">
          <div class="stat-label">Audit Chain Integrity</div>
          <div class="stat-value" style="font-size:20px;color:${audit.valid ? 'var(--success)' : 'var(--danger)'};">
            ${audit.valid ? '✓ Valid & Untampered' : '⚠ Chain Broken'}
          </div>
          <div class="stat-hint">${audit.checked_events} chained audit events verified</div>
          <button class="btn btn-sm" id="btn-verify-audit" style="margin-top:10px;" type="button">Re-Verify Hash Chain</button>
        </div>

        <div class="stat-card">
          <div class="stat-label">Encryption &amp; Key Separation</div>
          <div class="stat-value" style="font-size:15px;">AES-256-GCM + HKDF</div>
          <div class="stat-hint mono">${escapeHtml(sec.key_management.master_key_source)}</div>
          <div class="stat-hint">${escapeHtml(sec.key_management.password_hashing)}</div>
        </div>

        <div class="stat-card">
          <div class="stat-label">Active Sessions / Failed Logins</div>
          <div class="stat-value">${sec.active_sessions.length} / ${sec.failed_logins.length}</div>
          <div class="stat-hint">Versions: App ${escapeHtml(sec.app_version)} | ${escapeHtml(sec.parser_version)}</div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Encrypted Database Backups &amp; Restoration</h3>
            <p class="card-subtitle">SQLite hot-backup encrypted with AES-256-GCM (backups-at-rest key)</p>
          </div>
          ${isAdmin ? '<button class="btn btn-primary btn-sm" id="btn-create-backup" type="button">+ Create Encrypted Backup</button>' : '<span class="small muted">Administrator role required to create/restore backups</span>'}
        </div>
        ${sec.backups.length ? `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Backup File</th><th>Created</th><th>Size</th><th>Plaintext SHA-256</th><th>Action</th></tr></thead>
              <tbody>
                ${sec.backups.map((b) => `
                  <tr>
                    <td class="mono small">${escapeHtml(b.backup_filename)}</td>
                    <td class="mono small">${formatDate(b.created_at)}</td>
                    <td class="small">${Number(b.size_bytes).toLocaleString()} B</td>
                    <td class="mono small">${escapeHtml(b.plaintext_sha256.slice(0, 22))}...</td>
                    <td>${isAdmin ? `<button class="btn btn-sm restore-bk-btn" data-file="${escapeHtml(b.backup_filename)}" type="button">Verify &amp; Restore</button>` : '-'}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        ` : '<p class="muted small">No encrypted backups created yet.</p>'}
      </div>

      <div class="grid-2">
        <div class="card">
          <h3 class="card-title">Active User Sessions (${sec.active_sessions.length})</h3>
          <div class="table-wrap" style="margin-top:10px;">
            <table>
              <thead><tr><th>User</th><th>Role</th><th>IP</th><th>Last Seen</th><th>Action</th></tr></thead>
              <tbody>
                ${sec.active_sessions.map((s) => `
                  <tr>
                    <td>${escapeHtml(s.username)}</td>
                    <td><span class="badge badge-info">${escapeHtml(s.role)}</span></td>
                    <td class="mono small">${escapeHtml(s.ip_address)}</td>
                    <td class="mono small">${formatDate(s.last_seen_at)}</td>
                    <td>${s.session_id !== state.sessionId ? `<button class="btn btn-danger btn-sm rev-ses-btn" data-sid="${escapeHtml(s.session_id)}" type="button">Revoke</button>` : '<span class="small muted">Current</span>'}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <h3 class="card-title">Evidence Access &amp; Report Downloads</h3>
          <div class="table-wrap" style="margin-top:10px;max-height:260px;overflow-y:auto;">
            <table>
              <thead><tr><th>Time</th><th>User</th><th>Event</th><th>Details</th></tr></thead>
              <tbody>
                ${[...sec.evidence_access, ...sec.report_downloads].slice(0, 15).map((e) => `
                  <tr>
                    <td class="mono small">${formatDate(e.created_at)}</td>
                    <td>${escapeHtml(e.username)}</td>
                    <td><span class="badge badge-neutral">${escapeHtml(e.event_type)}</span></td>
                    <td class="small">${escapeHtml(e.details)}</td>
                  </tr>
                `).join('') || '<tr><td colspan="4" class="muted small">No access or download events yet.</td></tr>'}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div class="card">
        <h3 class="card-title">Security Events (Logins, Failures, Access Changes, Rejections)</h3>
        <div class="table-wrap" style="margin-top:10px;max-height:320px;overflow-y:auto;">
          <table>
            <thead><tr><th>Time</th><th>Severity</th><th>Event Type</th><th>User</th><th>Case</th><th>Outcome</th><th>Details</th></tr></thead>
            <tbody>
              ${sec.security_events.map((e) => `
                <tr>
                  <td class="mono small">${formatDate(e.created_at)}</td>
                  <td><span class="badge ${e.severity === 'High' ? 'badge-high' : e.severity === 'Medium' ? 'badge-medium' : 'badge-info'}">${escapeHtml(e.severity)}</span></td>
                  <td class="mono small">${escapeHtml(e.event_type)}</td>
                  <td>${escapeHtml(e.username || '-')}</td>
                  <td class="mono small">${escapeHtml(e.case_id || '-')}</td>
                  <td>${escapeHtml(e.outcome)}</td>
                  <td class="small">${escapeHtml(e.details)}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;

    container.querySelector('#btn-verify-audit').onclick = async () => {
      try {
        const res = await apiRequest('/api/security/audit/verify', { method: 'POST' });
        toast(res.valid ? `Audit chain valid (${res.checked_events} events)` : `Audit chain error: ${res.reason}`, res.valid ? 'success' : 'error');
        renderSecurityView(container);
      } catch (err) { toast(err.message, 'error'); }
    };

    const bkBtn = container.querySelector('#btn-create-backup');
    if (bkBtn) {
      bkBtn.onclick = async () => {
        try {
          const res = await apiRequest('/api/security/backups', {
            method: 'POST',
            body: JSON.stringify({ label: 'sec-center' }),
          });
          toast(`Backup created: ${res.backup.backup_filename}`, 'success');
          renderSecurityView(container);
        } catch (err) { toast(err.message, 'error'); }
      };
    }

    container.querySelectorAll('.restore-bk-btn').forEach((b) => {
      b.onclick = async () => {
        try {
          const res = await apiRequest('/api/security/backups/restore', {
            method: 'POST',
            body: JSON.stringify({ backup_filename: b.dataset.file }),
          });
          toast(`Database restored from ${res.restored_from}`, 'success');
          renderSecurityView(container);
        } catch (err) { toast(err.message, 'error'); }
      };
    });

    container.querySelectorAll('.rev-ses-btn').forEach((b) => {
      b.onclick = async () => {
        try {
          await apiRequest(`/api/auth/sessions/${encodeURIComponent(b.dataset.sid)}/revoke`, { method: 'POST' });
          toast('Session revoked.', 'success');
          renderSecurityView(container);
        } catch (err) { toast(err.message, 'error'); }
      };
    });
  } catch (err) {
    container.innerHTML = `<div class="banner banner-danger">${escapeHtml(err.message)} (Senior Investigator or Administrator role required for Security Center.)</div>`;
  }
}
