// Investigation Dashboard view
import { apiRequest } from '../api.js';
import { renderPriorityBarChart } from '../charts.js';
import { toggleGuideDrawer } from '../guide.js';
import { setState, state } from '../state.js';
import { badgePriority, beginnerGuideBanner, escapeHtml, formatDate, toast } from '../ui.js';

export async function renderDashboardView(container, helpers) {
  container.innerHTML = '<div class="card"><p class="muted">Loading investigation dashboard...</p></div>';
  try {
    const caseList = await apiRequest('/api/cases');
    setState({ cases: caseList.cases });
    const targetCaseId = state.activeCaseId || (caseList.cases[0]?.case_id || '');
    const nextParams = new URLSearchParams({ current_view: 'dashboard' });
    if (targetCaseId) nextParams.set('case_id', targetCaseId);

    const [dash, nextGuide] = await Promise.all([
      apiRequest('/api/dashboard'),
      apiRequest(`/api/ai/next-steps?${nextParams.toString()}`),
    ]);
    const m = dash.metrics;

    container.innerHTML = `
      ${beginnerGuideBanner(
        state.uiMode,
        'Welcome to TRACE-X',
        'Start by creating or selecting a case, uploading authorized logs or artifacts, clicking Start AI Investigation, reviewing findings, and generating a forensic report.'
      )}

      ${state.uiMode === 'beginner' ? `
        <div class="stepper">
          <div class="step-box ${m.total_investigations > 0 ? 'done' : ''}">
            <div class="step-num">Step 1</div>
            <div class="step-label">Create Investigation</div>
          </div>
          <div class="step-box ${m.total_evidence_items > 0 ? 'done' : ''}">
            <div class="step-num">Step 2</div>
            <div class="step-label">Upload Evidence &amp; SHA-256</div>
          </div>
          <div class="step-box ${m.total_findings > 0 ? 'done' : ''}">
            <div class="step-num">Step 3</div>
            <div class="step-label">Start AI Investigation</div>
          </div>
          <div class="step-box ${m.total_findings > 0 && m.pending_reviews === 0 ? 'done' : ''}">
            <div class="step-num">Step 4</div>
            <div class="step-label">Review &amp; Add Information</div>
          </div>
          <div class="step-box">
            <div class="step-num">Step 5</div>
            <div class="step-label">Generate &amp; Archive Report</div>
          </div>
        </div>
      ` : ''}

      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">💡 AI Advisor — What To Do Next</h3>
            <p class="card-subtitle">${escapeHtml(nextGuide.headline)}</p>
          </div>
          <button class="btn btn-primary btn-sm" id="dash-open-guide" type="button">Ask AI Guide</button>
        </div>
        <div class="grid-3" style="margin-bottom:0;">
          ${nextGuide.suggestions.map((s) => `
            <div class="guide-step-card">
              <div class="between">
                <strong class="small">${escapeHtml(s.title)}</strong>
                <span class="badge ${s.priority === 'high' ? 'badge-high' : s.priority === 'medium' ? 'badge-medium' : 'badge-info'}">${escapeHtml(s.priority)}</span>
              </div>
              <p class="small muted" style="margin:6px 0 10px;">${escapeHtml(s.reason)}</p>
              <button class="btn btn-sm dash-guide-nav" data-nav="${escapeHtml(s.target_nav)}" type="button">${escapeHtml(s.action_label)}</button>
            </div>
          `).join('')}
        </div>
      </div>

      <div class="grid-4">
        <div class="stat-card"><div class="stat-label">Total Investigations</div><div class="stat-value">${m.total_investigations}</div><div class="stat-hint">${m.active_investigations} active</div></div>
        <div class="stat-card"><div class="stat-label">Completed / Archived</div><div class="stat-value">${m.completed_investigations} / ${m.archived_investigations}</div><div class="stat-hint">Preserved permanently</div></div>
        <div class="stat-card"><div class="stat-label">Total Evidence Items</div><div class="stat-value">${m.total_evidence_items}</div><div class="stat-hint">Read-only encrypted vault</div></div>
        <div class="stat-card"><div class="stat-label">Findings / Pending Review</div><div class="stat-value">${m.total_findings} <span class="small muted">(${m.pending_reviews} pending)</span></div><div class="stat-hint">High: ${m.high_findings} | Med: ${m.medium_findings} | Low: ${m.low_findings}</div></div>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Findings by Priority Band</h3>
              <p class="card-subtitle">Explainable heuristic priority scores (0-100)</p>
            </div>
          </div>
          ${renderPriorityBarChart(m.high_findings, m.medium_findings, m.low_findings)}
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Pending Reviews</h3>
              <p class="card-subtitle">Findings awaiting human investigator confirmation</p>
            </div>
          </div>
          ${dash.pending_review_items.length ? `
            <div class="table-wrap">
              <table>
                <thead><tr><th>Case</th><th>Finding</th><th>Priority</th><th>Action</th></tr></thead>
                <tbody>
                  ${dash.pending_review_items.slice(0, 6).map((f) => `
                    <tr>
                      <td class="mono small">${escapeHtml(f.case_id)}</td>
                      <td>${escapeHtml(f.title)}</td>
                      <td>${badgePriority(f.priority_band)} <span class="small muted">${f.priority_score}</span></td>
                      <td><button class="btn btn-sm open-case-ai" data-case="${escapeHtml(f.case_id)}" type="button">Review</button></td>
                    </tr>
                  `).join('')}
                </tbody>
              </table>
            </div>
          ` : '<p class="muted small">No pending finding reviews right now.</p>'}
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Investigations Search &amp; Filter</h3>
            <p class="card-subtitle">Filter authorized cases by status, priority, or keyword</p>
          </div>
          <button class="btn btn-primary" id="dash-new-case-btn" type="button">+ New Investigation</button>
        </div>

        <div class="form-row" style="margin-bottom:14px;">
          <input id="dash-search" placeholder="Search case ID, title, org, lead..." />
          <select id="dash-status">
            <option value="">All Statuses</option>
            <option>New</option><option>In Progress</option><option>Under Review</option>
            <option>Evidence Collection</option><option>Analysis</option><option>Completed</option><option>Archived</option>
          </select>
          <select id="dash-priority">
            <option value="">All Priorities</option>
            <option>Critical</option><option>High</option><option>Medium</option><option>Low</option>
          </select>
          <select id="dash-sort">
            <option value="updated_at:desc">Recently Updated</option>
            <option value="created_at:desc">Newest Created</option>
            <option value="priority:asc">Priority</option>
            <option value="title:asc">Title (A-Z)</option>
          </select>
        </div>

        <div id="dash-cases-table"></div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Recent Investigation Activities</h3>
          <button class="btn btn-sm" id="dash-view-history" type="button">Open Full History</button>
        </div>
        ${dash.recent_activities.length ? `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Time</th><th>Case</th><th>User</th><th>Action</th><th>Details</th></tr></thead>
              <tbody>
                ${dash.recent_activities.map((a) => `
                  <tr>
                    <td class="mono small">${formatDate(a.created_at)}</td>
                    <td class="mono small">${escapeHtml(a.case_id || '-')}</td>
                    <td>${escapeHtml(a.username)}</td>
                    <td><span class="badge badge-neutral">${escapeHtml(a.action)}</span></td>
                    <td>${escapeHtml(a.description)}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        ` : '<p class="muted small">No recent case activity recorded yet.</p>'}
      </div>
    `;

    function renderCaseRows(cases) {
      const box = container.querySelector('#dash-cases-table');
      if (!cases.length) {
        box.innerHTML = '<p class="muted small">No matching investigations found.</p>';
        return;
      }
      box.innerHTML = `
        <div class="table-wrap">
          <table>
            <thead><tr><th>Case ID</th><th>Title</th><th>Category</th><th>Status</th><th>Priority</th><th>Evidence / Findings</th><th>Updated</th><th>Action</th></tr></thead>
            <tbody>
              ${cases.map((c) => `
                <tr>
                  <td class="mono small">${escapeHtml(c.case_id)} ${c.is_password_protected ? '<span title="Case Password Protected">🔒</span>' : ''}</td>
                  <td><strong>${escapeHtml(c.title)}</strong><br/><span class="small muted">${escapeHtml(c.organization)}</span></td>
                  <td>${escapeHtml(c.incident_category)}</td>
                  <td><span class="badge badge-info">${escapeHtml(c.status)}</span></td>
                  <td>${badgePriority(c.priority)}</td>
                  <td>${c.evidence_count || 0} / ${c.finding_count || 0}</td>
                  <td class="mono small">${formatDate(c.updated_at)}</td>
                  <td><button class="btn btn-sm btn-primary select-case-btn" data-case="${escapeHtml(c.case_id)}" type="button">Open Case</button></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      `;
      box.querySelectorAll('.select-case-btn').forEach((btn) => {
        btn.onclick = () => helpers.openCase(btn.dataset.case, 'investigations');
      });
    }

    renderCaseRows(caseList.cases);

    async function applyFilter() {
      const search = container.querySelector('#dash-search').value.trim();
      const status = container.querySelector('#dash-status').value;
      const priority = container.querySelector('#dash-priority').value;
      const [sort_by, sort_dir] = container.querySelector('#dash-sort').value.split(':');
      const params = new URLSearchParams();
      if (search) params.set('search', search);
      if (status) params.set('status', status);
      if (priority) params.set('priority', priority);
      params.set('sort_by', sort_by);
      params.set('sort_dir', sort_dir);
      const res = await apiRequest(`/api/cases?${params.toString()}`);
      renderCaseRows(res.cases);
    }

    container.querySelector('#dash-search').oninput = applyFilter;
    container.querySelector('#dash-status').onchange = applyFilter;
    container.querySelector('#dash-priority').onchange = applyFilter;
    container.querySelector('#dash-sort').onchange = applyFilter;
    container.querySelector('#dash-new-case-btn').onclick = () => helpers.navigate('investigations', { openCreate: true });
    container.querySelector('#dash-view-history').onclick = () => helpers.navigate('history');
    container.querySelector('#dash-open-guide').onclick = () => toggleGuideDrawer(helpers, true);
    container.querySelectorAll('.dash-guide-nav').forEach((b) => {
      b.onclick = () => helpers.navigate(b.dataset.nav);
    });
    container.querySelectorAll('.open-case-ai').forEach((b) => {
      b.onclick = () => helpers.openCase(b.dataset.case, 'ai');
    });
  } catch (err) {
    toast(err.message, 'error');
    container.innerHTML = `<div class="banner banner-danger">${escapeHtml(err.message)}</div>`;
  }
}
