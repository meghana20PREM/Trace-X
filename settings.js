// Settings view: Profile, Beginner/Advanced Mode, Password, MFA setup, Sessions, Admin user & registration controls
import { apiRequest } from '../api.js';
import { setState, state } from '../state.js';
import { escapeHtml, formatDate, toast } from '../ui.js';

export async function renderSettingsView(container, helpers) {
  const isAdmin = state.user?.role === 'Administrator';
  try {
    const [sesRes, aiRes, settingsRes, usersRes] = await Promise.all([
      apiRequest('/api/auth/sessions'),
      apiRequest('/api/ai/status'),
      apiRequest('/api/admin/settings'),
      isAdmin ? apiRequest('/api/admin/users') : Promise.resolve({ users: [] }),
    ]);

    let mfaSetupData = null;

    function draw() {
      const u = state.user;
      container.innerHTML = `
        <div class="grid-2">
          <div class="card">
            <h3 class="card-title">User Profile &amp; Interface Mode</h3>
            <form id="profile-form" style="margin-top:12px;">
              <div class="form-group"><label>Username</label><input value="${escapeHtml(u.username)}" disabled /></div>
              <div class="form-group"><label>Role</label><input value="${escapeHtml(u.role)}" disabled /></div>
              <div class="form-group"><label>Full Name</label><input id="prof-name" value="${escapeHtml(u.full_name)}" required /></div>
              <div class="form-group">
                <label>Experience Mode</label>
                <select id="prof-mode">
                  <option value="beginner" ${state.uiMode === 'beginner' ? 'selected' : ''}>Beginner Mode (Guided explanations &amp; simple labels)</option>
                  <option value="advanced" ${state.uiMode === 'advanced' ? 'selected' : ''}>Advanced Mode (Raw artifacts, rule IDs, full hashes)</option>
                </select>
              </div>
              <button class="btn btn-primary" type="submit">Save Profile &amp; Mode</button>
            </form>
          </div>

          <div class="card">
            <h3 class="card-title">Password &amp; Multi-Factor Authentication (TOTP MFA)</h3>
            <form id="pw-form" style="margin-top:12px;">
              <div class="form-group"><label>Current Password</label><input id="pw-cur" type="password" required /></div>
              <div class="form-group"><label>New Password (8+ chars, letters &amp; numbers)</label><input id="pw-new" type="password" required /></div>
              <button class="btn" type="submit">Change Password</button>
            </form>

            <div style="margin-top:16px;border-top:1px solid var(--border);padding-top:14px;">
              <div class="between">
                <strong>TOTP MFA Status:</strong>
                <span class="badge ${u.mfa_enabled ? 'badge-ok' : 'badge-neutral'}">${u.mfa_enabled ? 'Enabled' : 'Disabled'}</span>
              </div>
              <div class="flex" style="margin-top:10px;">
                ${!u.mfa_enabled ? '<button class="btn btn-primary btn-sm" id="btn-mfa-setup" type="button">Setup Authenticator MFA</button>' : '<button class="btn btn-danger btn-sm" id="btn-mfa-disable" type="button">Disable MFA</button>'}
              </div>
              ${mfaSetupData ? `
                <div class="banner banner-info" style="margin-top:10px;">
                  <div><strong>Secret Key:</strong> <span class="mono">${escapeHtml(mfaSetupData.secret)}</span></div>
                  <div class="small muted" style="word-break:break-all;margin-top:4px;">URI: ${escapeHtml(mfaSetupData.provisioning_uri)}</div>
                  <form id="mfa-verify-form" class="flex" style="margin-top:8px;">
                    <input id="mfa-verify-code" placeholder="Enter 6-digit code" required style="max-width:180px;" />
                    <button class="btn btn-success btn-sm" type="submit">Activate MFA</button>
                  </form>
                </div>
              ` : ''}
            </div>
          </div>
        </div>

        <div class="card">
          <h3 class="card-title">AI Provider &amp; Privacy Configuration</h3>
          <div class="banner banner-info" style="margin-top:10px;margin-bottom:0;">
            <div><strong>Orchestrator:</strong> ${escapeHtml(aiRes.engine.architecture)}</div>
            <div><strong>Local Engine:</strong> ${escapeHtml(aiRes.engine.local_grounded_engine)}</div>
            <div><strong>External AI Enabled:</strong> ${aiRes.engine.external_ai_enabled ? `Yes (${escapeHtml(aiRes.engine.external_ai_model || 'custom')})` : 'No (100% local on-host processing; API keys stored only in backend env vars)'}</div>
            <div><strong>Privacy Guarantee:</strong> ${escapeHtml(aiRes.engine.privacy_guarantee)}</div>
          </div>
        </div>

        <div class="card">
          <h3 class="card-title">My Active &amp; Recent Sessions</h3>
          <div class="table-wrap" style="margin-top:10px;">
            <table>
              <thead><tr><th>Session ID</th><th>IP</th><th>Created</th><th>Expires</th><th>Status</th><th>Action</th></tr></thead>
              <tbody>
                ${sesRes.sessions.map((s) => `
                  <tr>
                    <td class="mono small">${escapeHtml(s.session_id)}</td>
                    <td class="mono small">${escapeHtml(s.ip_address)}</td>
                    <td class="mono small">${formatDate(s.created_at)}</td>
                    <td class="mono small">${formatDate(s.expires_at)}</td>
                    <td>${s.revoked_at ? '<span class="badge badge-neutral">Revoked</span>' : '<span class="badge badge-ok">Active</span>'}</td>
                    <td>${!s.revoked_at && s.session_id !== sesRes.current_session_id ? `<button class="btn btn-danger btn-sm rev-my-ses" data-sid="${escapeHtml(s.session_id)}" type="button">Revoke</button>` : (s.session_id === sesRes.current_session_id ? '<span class="small muted">Current</span>' : '-')}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        </div>

        ${isAdmin ? `
          <div class="card">
            <h3 class="card-title">Administrator Controls</h3>
            <div class="flex" style="margin:10px 0 14px;">
              <label style="display:flex;align-items:center;gap:8px;margin:0;cursor:pointer;">
                <input type="checkbox" id="adm-reg-toggle" ${settingsRes.settings.registration_enabled === 'true' ? 'checked' : ''} style="width:auto;" />
                Enable Self-Registration on Login Page
              </label>
              <button class="btn btn-sm btn-primary" id="adm-save-settings" type="button">Save Setting</button>
            </div>

            <h4>Create User Account</h4>
            <form id="adm-user-form" class="form-row" style="margin-bottom:14px;">
              <input id="au-user" placeholder="Username" required />
              <input id="au-name" placeholder="Full Name" required />
              <input id="au-email" type="email" placeholder="Email" required />
              <select id="au-role"><option>Investigator</option><option>Senior Investigator</option><option>Viewer</option><option>Administrator</option></select>
              <input id="au-pw" type="password" placeholder="Password (8+ chars)" required />
              <button class="btn btn-primary" type="submit">Create User</button>
            </form>

            <div class="table-wrap">
              <table>
                <thead><tr><th>Username</th><th>Full Name</th><th>Role</th><th>MFA</th><th>Last Login</th></tr></thead>
                <tbody>
                  ${usersRes.users.map((usr) => `
                    <tr>
                      <td class="mono small">${escapeHtml(usr.username)}</td>
                      <td>${escapeHtml(usr.full_name)}</td>
                      <td><span class="badge badge-info">${escapeHtml(usr.role)}</span></td>
                      <td>${usr.mfa_enabled ? 'Yes' : 'No'}</td>
                      <td class="mono small">${formatDate(usr.last_login_at)}</td>
                    </tr>
                  `).join('')}
                </tbody>
              </table>
            </div>
          </div>
        ` : ''}
      `;

      container.querySelector('#profile-form').onsubmit = async (e) => {
        e.preventDefault();
        try {
          const res = await apiRequest('/api/auth/profile', {
            method: 'PATCH',
            body: JSON.stringify({
              full_name: container.querySelector('#prof-name').value.trim(),
              ui_mode: container.querySelector('#prof-mode').value,
            }),
          });
          setState({ user: res.user, uiMode: res.user.ui_mode });
          toast('Profile and mode saved.', 'success');
          helpers.rerenderShell();
        } catch (err) { toast(err.message, 'error'); }
      };

      container.querySelector('#pw-form').onsubmit = async (e) => {
        e.preventDefault();
        try {
          await apiRequest('/api/auth/change-password', {
            method: 'POST',
            body: JSON.stringify({
              current_password: container.querySelector('#pw-cur').value,
              new_password: container.querySelector('#pw-new').value,
            }),
          });
          toast('Password updated successfully.', 'success');
          container.querySelector('#pw-form').reset();
        } catch (err) { toast(err.message, 'error'); }
      };

      const setupBtn = container.querySelector('#btn-mfa-setup');
      if (setupBtn) {
        setupBtn.onclick = async () => {
          try {
            mfaSetupData = await apiRequest('/api/auth/mfa/setup', { method: 'POST' });
            draw();
          } catch (err) { toast(err.message, 'error'); }
        };
      }
      const disBtn = container.querySelector('#btn-mfa-disable');
      if (disBtn) {
        disBtn.onclick = async () => {
          try {
            await apiRequest('/api/auth/mfa/disable', { method: 'POST' });
            setState({ user: { ...state.user, mfa_enabled: false } });
            toast('MFA disabled.', 'info');
            draw();
          } catch (err) { toast(err.message, 'error'); }
        };
      }
      const mfaVerifyForm = container.querySelector('#mfa-verify-form');
      if (mfaVerifyForm) {
        mfaVerifyForm.onsubmit = async (e) => {
          e.preventDefault();
          try {
            await apiRequest('/api/auth/mfa/enable', {
              method: 'POST',
              body: JSON.stringify({ code: container.querySelector('#mfa-verify-code').value.trim() }),
            });
            mfaSetupData = null;
            setState({ user: { ...state.user, mfa_enabled: true } });
            toast('TOTP MFA enabled!', 'success');
            draw();
          } catch (err) { toast(err.message, 'error'); }
        };
      }

      container.querySelectorAll('.rev-my-ses').forEach((b) => {
        b.onclick = async () => {
          try {
            await apiRequest(`/api/auth/sessions/${encodeURIComponent(b.dataset.sid)}/revoke`, { method: 'POST' });
            toast('Session revoked.', 'success');
            renderSettingsView(container, helpers);
          } catch (err) { toast(err.message, 'error'); }
        };
      });

      if (isAdmin) {
        container.querySelector('#adm-save-settings').onclick = async () => {
          try {
            const enabled = container.querySelector('#adm-reg-toggle').checked;
            await apiRequest('/api/admin/settings', {
              method: 'PATCH',
              body: JSON.stringify({ registration_enabled: enabled }),
            });
            setState({ registrationEnabled: enabled });
            toast('System settings updated.', 'success');
          } catch (err) { toast(err.message, 'error'); }
        };
        container.querySelector('#adm-user-form').onsubmit = async (e) => {
          e.preventDefault();
          try {
            await apiRequest('/api/admin/users', {
              method: 'POST',
              body: JSON.stringify({
                username: container.querySelector('#au-user').value.trim(),
                full_name: container.querySelector('#au-name').value.trim(),
                email: container.querySelector('#au-email').value.trim(),
                role: container.querySelector('#au-role').value,
                password: container.querySelector('#au-pw').value,
              }),
            });
            toast('User created.', 'success');
            renderSettingsView(container, helpers);
          } catch (err) { toast(err.message, 'error'); }
        };
      }
    }

    draw();
  } catch (err) {
    container.innerHTML = `<div class="banner banner-danger">${escapeHtml(err.message)}</div>`;
  }
}
