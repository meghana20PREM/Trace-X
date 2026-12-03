// Complete Investigation History view (persistent append-only audit trail)
import { apiRequest } from '../api.js';
import { state } from '../state.js';
import { beginnerGuideBanner, escapeHtml, formatDate, toast } from '../ui.js';

export async function renderHistoryView(container) {
  container.innerHTML = `
    ${beginnerGuideBanner(
      state.uiMode,
      'Complete Investigation History',
      'Every case creation, update, evidence upload, hash check, AI run, finding review, report export, and access event is permanently recorded in an append-only audit trail.'
    )}

    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Investigation Activity History</h2>
          <p class="card-subtitle">Filter by case, activity type, user, date range, or keyword</p>
        </div>
      </div>

      <div class="form-row" style="margin-bottom:14px;">
        <select id="hist-case">
          <option value="">All Authorized Cases</option>
          ${state.cases.map((c) => `<option value="${escapeHtml(c.case_id)}" ${state.activeCaseId === c.case_id ? 'selected' : ''}>${escapeHtml(c.case_id)} — ${escapeHtml(c.title.slice(0, 32))}</option>`).join('')}
        </select>
        <input id="hist-user" placeholder="Filter by username..." />
        <input id="hist-action" placeholder="Action (e.g. REPORT_GENERATED)" />
        <input id="hist-search" placeholder="Search description..." />
        <input id="hist-from" placeholder="From ISO date (2026-01-01)" />
      </div>

      <div id="hist-table-wrap"><p class="muted small">Loading investigation history...</p></div>
    </div>
  `;

  async function loadHistory() {
    const params = new URLSearchParams();
    const cid = container.querySelector('#hist-case').value;
    const u = container.querySelector('#hist-user').value.trim();
    const act = container.querySelector('#hist-action').value.trim();
    const sr = container.querySelector('#hist-search').value.trim();
    const df = container.querySelector('#hist-from').value.trim();
    if (cid) params.set('case_id', cid);
    if (u) params.set('username', u);
    if (act) params.set('action', act);
    if (sr) params.set('search', sr);
    if (df) params.set('date_from', df);

    try {
      const res = await apiRequest(`/api/history?${params.toString()}`);
      const wrap = container.querySelector('#hist-table-wrap');
      if (!res.history.length) {
        wrap.innerHTML = '<p class="muted small">No matching history records found.</p>';
        return;
      }
      wrap.innerHTML = `
        <div class="table-wrap">
          <table>
            <thead><tr><th>Activity ID</th><th>Date &amp; Time</th><th>Case</th><th>User</th><th>Action</th><th>Outcome</th><th>Related</th><th>Description</th></tr></thead>
            <tbody>
              ${res.history.map((h) => `
                <tr>
                  <td class="mono small">${escapeHtml(h.activity_id)}</td>
                  <td class="mono small">${formatDate(h.created_at)}</td>
                  <td class="mono small">${escapeHtml(h.case_id || '-')}</td>
                  <td>${escapeHtml(h.username)}</td>
                  <td><span class="badge badge-info">${escapeHtml(h.action)}</span></td>
                  <td><span class="badge ${h.outcome === 'success' ? 'badge-ok' : 'badge-high'}">${escapeHtml(h.outcome)}</span></td>
                  <td class="mono small">${escapeHtml(h.related_entity_id || '-')}</td>
                  <td class="small">${escapeHtml(h.description)}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      `;
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  ['#hist-case'].forEach((s) => { container.querySelector(s).onchange = loadHistory; });
  ['#hist-user', '#hist-action', '#hist-search', '#hist-from'].forEach((s) => { container.querySelector(s).oninput = loadHistory; });
  await loadHistory();
}
