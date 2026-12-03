// TRACE-X SPA Root Controller
import { apiRequest, setCsrfToken } from './api.js';
import { isGuideOpen, renderGuideDrawer, toggleGuideDrawer } from './guide.js';
import { setState, state } from './state.js';
import { escapeHtml, toast } from './ui.js';
import { renderAiInvestigatorView } from './views/ai_investigator.js';
import { renderAuthView } from './views/auth.js';
import { renderDashboardView } from './views/dashboard.js';
import { renderEvidenceView } from './views/evidence.js';
import { renderHistoryView } from './views/history.js';
import { renderInsightsView } from './views/insights.js';
import { renderInvestigationsView } from './views/investigations.js';
import { renderReportsView } from './views/reports.js';
import { renderSecurityView } from './views/security.js';
import { renderSettingsView } from './views/settings.js';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', icon: '📊' },
  { id: 'investigations', label: 'Investigations', icon: '🗂' },
  { id: 'ai', label: 'AI Investigator', icon: '🧠' },
  { id: 'evidence', label: 'Evidence Center', icon: '🔐' },
  { id: 'insights', label: 'Investigation Insights', icon: '🕸' },
  { id: 'history', label: 'Investigation History', icon: '📜' },
  { id: 'reports', label: 'Report Center', icon: '📄' },
  { id: 'security', label: 'Security Center', icon: '🛡' },
  { id: 'settings', label: 'Settings', icon: '⚙' },
];

const root = document.getElementById('app');

async function bootstrap() {
  try {
    const pub = await apiRequest('/api/auth/config');
    setState({ registrationEnabled: Boolean(pub.registration_enabled) });
  } catch (_) {}

  try {
    const me = await apiRequest('/api/auth/me');
    setCsrfToken(me.csrf_token);
    setState({
      user: me.user,
      sessionId: me.session_id,
      uiMode: me.user.ui_mode || 'beginner',
    });
    await refreshCasesAndRender();
  } catch (_) {
    renderAuthView(root, refreshCasesAndRender);
  }
}

async function refreshCasesAndRender() {
  try {
    const list = await apiRequest('/api/cases');
    const patch = { cases: list.cases };
    if (!state.activeCaseId && list.cases.length) {
      patch.activeCaseId = list.cases[0].case_id;
    }
    setState(patch);
  } catch (_) {}
  renderShell();
}

function renderShell(navOpts = {}) {
  if (!state.user) {
    renderAuthView(root, refreshCasesAndRender);
    return;
  }

  root.innerHTML = `
    <div class="app-shell">
      <aside class="sidebar">
        <div class="brand-mark" style="margin-bottom:6px;padding:4px 6px;">
          <div class="brand-shield" style="width:34px;height:34px;font-size:15px;">TX</div>
          <div>
            <div class="brand-title" style="font-size:17px;">TRACE-X</div>
            <div class="brand-sub">Forensic AI Platform</div>
          </div>
        </div>

        <nav class="nav-list" aria-label="Main Navigation">
          ${NAV_ITEMS.map((item) => `
            <button class="nav-item ${state.currentNav === item.id ? 'active' : ''}" data-nav="${item.id}" type="button">
              <span class="nav-icon">${item.icon}</span>
              <span>${escapeHtml(item.label)}</span>
            </button>
          `).join('')}
        </nav>

        <div style="border-top:1px solid var(--border);padding-top:10px;margin-top:10px;">
          <div class="small"><strong>${escapeHtml(state.user.full_name)}</strong></div>
          <div class="small muted">${escapeHtml(state.user.role)}</div>
          <button class="btn btn-sm" id="btn-logout" style="width:100%;margin-top:8px;" type="button">Sign Out</button>
        </div>
      </aside>

      <div class="main-area">
        <header class="topbar">
          <div class="topbar-left">
            <label for="global-case-select" style="margin:0;white-space:nowrap;">Active Case:</label>
            <select id="global-case-select" style="min-width:250px;width:auto;">
              <option value="">-- Select Case --</option>
              ${state.cases.map((c) => `
                <option value="${escapeHtml(c.case_id)}" ${state.activeCaseId === c.case_id ? 'selected' : ''}>
                  ${escapeHtml(c.case_id)} — ${escapeHtml(c.title.slice(0, 36))} (${escapeHtml(c.status)})
                </option>
              `).join('')}
            </select>
          </div>
          <div class="topbar-right">
            <button class="btn btn-primary btn-sm" id="btn-ai-guide" type="button">💡 AI Guide: What Next?</button>
            <div class="mode-toggle" title="Switch between guided Beginner Mode and technical Advanced Mode">
              <button id="mode-beginner" class="${state.uiMode === 'beginner' ? 'active' : ''}" type="button">Beginner</button>
              <button id="mode-advanced" class="${state.uiMode === 'advanced' ? 'active' : ''}" type="button">Advanced</button>
            </div>
          </div>
        </header>

        <main class="content-body" id="view-root"></main>
      </div>
    </div>
  `;

  root.querySelectorAll('.nav-item').forEach((btn) => {
    btn.onclick = () => navigate(btn.dataset.nav);
  });

  root.querySelector('#global-case-select').onchange = (e) => {
    setState({ activeCaseId: e.target.value || null });
    renderCurrentView();
    if (isGuideOpen()) renderGuideDrawer({ navigate, openCase, rerenderShell: () => renderShell() });
  };

  root.querySelector('#btn-ai-guide').onclick = () => {
    toggleGuideDrawer({ navigate, openCase, rerenderShell: () => renderShell() });
  };

  root.querySelector('#mode-beginner').onclick = () => switchMode('beginner');
  root.querySelector('#mode-advanced').onclick = () => switchMode('advanced');

  root.querySelector('#btn-logout').onclick = async () => {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } catch (_) {}
    setCsrfToken('');
    setState({ user: null, sessionId: null, activeCaseId: null, cases: [], caseDetail: null });
    toast('Signed out securely.', 'info');
    renderAuthView(root, refreshCasesAndRender);
  };

  renderCurrentView(navOpts);
}

async function switchMode(mode) {
  setState({ uiMode: mode });
  try {
    await apiRequest('/api/auth/profile', {
      method: 'PATCH',
      body: JSON.stringify({ ui_mode: mode }),
    });
  } catch (_) {}
  renderShell();
}

function navigate(navId, opts = {}) {
  setState({ currentNav: navId });
  renderShell(opts);
}

function openCase(caseId, targetNav = 'investigations') {
  setState({ activeCaseId: caseId, currentNav: targetNav });
  renderShell();
}

async function renderCurrentView(opts = {}) {
  const viewRoot = document.getElementById('view-root');
  if (!viewRoot) return;
  const helpers = { navigate, openCase, rerenderShell: () => renderShell() };

  if (isGuideOpen()) renderGuideDrawer(helpers);

  switch (state.currentNav) {
    case 'dashboard':
      await renderDashboardView(viewRoot, helpers);
      break;
    case 'investigations':
      await renderInvestigationsView(viewRoot, helpers, opts);
      break;
    case 'ai':
      await renderAiInvestigatorView(viewRoot, helpers);
      break;
    case 'evidence':
      await renderEvidenceView(viewRoot, helpers);
      break;
    case 'insights':
      await renderInsightsView(viewRoot, helpers);
      break;
    case 'history':
      await renderHistoryView(viewRoot, helpers);
      break;
    case 'reports':
      await renderReportsView(viewRoot, helpers);
      break;
    case 'security':
      await renderSecurityView(viewRoot, helpers);
      break;
    case 'settings':
      await renderSettingsView(viewRoot, helpers);
      break;
    default:
      await renderDashboardView(viewRoot, helpers);
  }
}

bootstrap();
