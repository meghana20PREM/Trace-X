// Authentication view: Login, MFA, Registration (if enabled), Password Reset
import { apiRequest, setCsrfToken } from '../api.js';
import { setState, state } from '../state.js';
import { escapeHtml, toast } from '../ui.js';

export function renderAuthView(container, onAuthenticated) {
  let tab = 'login'; // login | register | reset
  let needMfa = false;

  async function render() {
    container.innerHTML = `
      <div class="auth-wrapper">
        <div class="auth-card">
          <div class="brand-mark">
            <div class="brand-shield">TX</div>
            <div>
              <h1 class="brand-title">TRACE-X</h1>
              <p class="brand-sub">AI-Powered Digital Forensic &amp; Case Management Platform</p>
            </div>
          </div>

          <div class="tabs">
            <button class="tab-btn ${tab === 'login' ? 'active' : ''}" id="tab-login" type="button">Sign In</button>
            ${state.registrationEnabled ? `<button class="tab-btn ${tab === 'register' ? 'active' : ''}" id="tab-register" type="button">Register</button>` : ''}
            <button class="tab-btn ${tab === 'reset' ? 'active' : ''}" id="tab-reset" type="button">Password Reset</button>
          </div>

          <div id="auth-form-area"></div>

          <div class="banner banner-info" style="margin-top:16px;margin-bottom:0;">
            <strong>Synthetic Demo Accounts (Lab/Hackathon Only):</strong>
            <div class="small mono" style="margin-top:6px;line-height:1.6;">
              admin / TraceX!Admin2026 (Administrator)<br/>
              lead.investigator / TraceX!Senior2026 (Senior Investigator)<br/>
              investigator / TraceX!Invest2026 (Investigator)<br/>
              viewer / TraceX!Viewer2026 (Viewer)
            </div>
          </div>
        </div>
      </div>
    `;

    container.querySelector('#tab-login').onclick = () => { tab = 'login'; needMfa = false; render(); };
    const regBtn = container.querySelector('#tab-register');
    if (regBtn) regBtn.onclick = () => { tab = 'register'; render(); };
    container.querySelector('#tab-reset').onclick = () => { tab = 'reset'; render(); };

    const area = container.querySelector('#auth-form-area');
    if (tab === 'login') {
      area.innerHTML = `
        <form id="login-form">
          <div class="form-group">
            <label for="login-username">Username</label>
            <input id="login-username" required autocomplete="username" placeholder="e.g. lead.investigator" />
          </div>
          <div class="form-group">
            <label for="login-password">Password</label>
            <input id="login-password" type="password" required autocomplete="current-password" />
          </div>
          ${needMfa ? `
            <div class="form-group">
              <label for="login-mfa">6-Digit TOTP MFA Code</label>
              <input id="login-mfa" required placeholder="123456" maxlength="10" />
            </div>
          ` : ''}
          <button class="btn btn-primary" style="width:100%;" type="submit">Sign In to TRACE-X</button>
        </form>
      `;
      area.querySelector('#login-form').onsubmit = async (e) => {
        e.preventDefault();
        const username = area.querySelector('#login-username').value.trim();
        const password = area.querySelector('#login-password').value;
        const mfaEl = area.querySelector('#login-mfa');
        const mfa_code = mfaEl ? mfaEl.value.trim() : null;
        try {
          const data = await apiRequest('/api/auth/login', {
            method: 'POST',
            body: JSON.stringify({ username, password, mfa_code }),
          });
          setCsrfToken(data.csrf_token);
          setState({
            user: data.user,
            sessionId: data.session_id,
            uiMode: data.user.ui_mode || 'beginner',
          });
          toast(`Welcome back, ${data.user.full_name}`, 'success');
          await onAuthenticated();
        } catch (err) {
          if (err.message === 'MFA_REQUIRED') {
            needMfa = true;
            toast('Enter your 6-digit MFA authenticator code.', 'info');
            render();
            setTimeout(() => {
              const uEl = document.querySelector('#login-username');
              const pEl = document.querySelector('#login-password');
              if (uEl) uEl.value = username;
              if (pEl) pEl.value = password;
            }, 0);
          } else {
            toast(err.message, 'error');
          }
        }
      };
    } else if (tab === 'register') {
      area.innerHTML = `
        <form id="reg-form">
          <div class="form-group"><label>Username</label><input id="reg-user" required /></div>
          <div class="form-group"><label>Full Name</label><input id="reg-name" required /></div>
          <div class="form-group"><label>Email</label><input id="reg-email" type="email" required /></div>
          <div class="form-group"><label>Password (8+ chars, letters &amp; numbers)</label><input id="reg-pw" type="password" required /></div>
          <button class="btn btn-primary" style="width:100%;" type="submit">Create Investigator Account</button>
        </form>
      `;
      area.querySelector('#reg-form').onsubmit = async (e) => {
        e.preventDefault();
        try {
          await apiRequest('/api/auth/register', {
            method: 'POST',
            body: JSON.stringify({
              username: area.querySelector('#reg-user').value.trim(),
              full_name: area.querySelector('#reg-name').value.trim(),
              email: area.querySelector('#reg-email').value.trim(),
              password: area.querySelector('#reg-pw').value,
            }),
          });
          toast('Account created! Sign in with your credentials.', 'success');
          tab = 'login';
          render();
        } catch (err) {
          toast(err.message, 'error');
        }
      };
    } else {
      area.innerHTML = `
        <form id="reset-req-form">
          <div class="form-group"><label>Username or Email</label><input id="rst-ident" required /></div>
          <button class="btn" type="submit">Generate Reset Token</button>
        </form>
        <div id="rst-token-msg" class="small muted" style="margin:10px 0;"></div>
        <form id="reset-complete-form" style="margin-top:12px;">
          <div class="form-group"><label>Reset Token</label><input id="rst-tok" required /></div>
          <div class="form-group"><label>New Password</label><input id="rst-pw" type="password" required /></div>
          <button class="btn btn-primary" type="submit">Reset Password</button>
        </form>
      `;
      area.querySelector('#reset-req-form').onsubmit = async (e) => {
        e.preventDefault();
        try {
          const res = await apiRequest('/api/auth/password-reset/request', {
            method: 'POST',
            body: JSON.stringify({ username_or_email: area.querySelector('#rst-ident').value.trim() }),
          });
          const msgEl = area.querySelector('#rst-token-msg');
          msgEl.innerHTML = escapeHtml(res.message) + (res.dev_reset_token ? `<br/><span class="mono">Local MVP Token: ${escapeHtml(res.dev_reset_token)}</span>` : '');
        } catch (err) {
          toast(err.message, 'error');
        }
      };
      area.querySelector('#reset-complete-form').onsubmit = async (e) => {
        e.preventDefault();
        try {
          await apiRequest('/api/auth/password-reset/complete', {
            method: 'POST',
            body: JSON.stringify({
              reset_token: area.querySelector('#rst-tok').value.trim(),
              new_password: area.querySelector('#rst-pw').value,
            }),
          });
          toast('Password updated. Please sign in.', 'success');
          tab = 'login';
          render();
        } catch (err) {
          toast(err.message, 'error');
        }
      };
    }
  }

  render();
}
