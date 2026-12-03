// Investigation Insights view: Interactive Timeline, Relationship Graph, and Artifact Analytics
import { apiRequest } from '../api.js';
import { renderCategoryDistributionSvg } from '../charts.js';
import { mountRelationshipGraph } from '../graph.js';
import { state } from '../state.js';
import { badgePriority, beginnerGuideBanner, escapeHtml, toast } from '../ui.js';

export async function renderInsightsView(container) {
  if (!state.activeCaseId) {
    container.innerHTML = '<div class="card"><p class="muted">Select or create a case first to explore timeline and relationship insights.</p></div>';
    return;
  }

  let activeTab = 'timeline'; // timeline | graph | analytics

  async function loadAndRender() {
    try {
      const [tlRes, graphRes, evRes] = await Promise.all([
        apiRequest(`/api/cases/${encodeURIComponent(state.activeCaseId)}/timeline`),
        apiRequest(`/api/cases/${encodeURIComponent(state.activeCaseId)}/graph`),
        apiRequest(`/api/cases/${encodeURIComponent(state.activeCaseId)}/evidence`),
      ]);
      renderView(tlRes.timeline, graphRes, evRes.evidence);
    } catch (err) {
      if (err.status === 423) {
        container.innerHTML = `<div class="banner banner-warn">🔒 Case ${escapeHtml(state.activeCaseId)} is password-protected. Unlock it in Investigations first.</div>`;
      } else {
        container.innerHTML = `<div class="banner banner-danger">${escapeHtml(err.message)}</div>`;
      }
    }
  }

  function renderView(timeline, graph, evidenceList) {
    container.innerHTML = `
      ${beginnerGuideBanner(
        state.uiMode,
        'Timeline & Relationship Graph',
        'Explore events in chronological order (with explicit timezone status so unknown timezones are never guessed) and click nodes/edges in the Relationship Graph to see exact evidence proof.'
      )}

      <div class="card">
        <div class="between">
          <div>
            <h2 class="card-title">Investigation Insights — <span class="mono">${escapeHtml(state.activeCaseId)}</span></h2>
            <p class="card-subtitle">${timeline.length} timeline events • ${graph.nodes.length} graph entities • ${graph.edges.length} evidence-backed links</p>
          </div>
          <div class="tabs" style="border:none;margin:0;padding:0;">
            <button class="tab-btn ${activeTab === 'timeline' ? 'active' : ''}" data-t="timeline" type="button">🕒 Interactive Timeline</button>
            <button class="tab-btn ${activeTab === 'graph' ? 'active' : ''}" data-t="graph" type="button">🕸 Relationship Graph</button>
            <button class="tab-btn ${activeTab === 'analytics' ? 'active' : ''}" data-t="analytics" type="button">📊 Case Analytics</button>
          </div>
        </div>
      </div>

      <div id="insights-body"></div>
    `;

    container.querySelectorAll('.tab-btn').forEach((b) => {
      b.onclick = () => { activeTab = b.dataset.t; renderTab(timeline, graph, evidenceList); };
    });
    renderTab(timeline, graph, evidenceList);
  }

  function renderTab(timeline, graph, evidenceList) {
    container.querySelectorAll('.tab-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.t === activeTab);
    });
    const body = container.querySelector('#insights-body');

    if (activeTab === 'timeline') {
      const artifactTypes = [...new Set(timeline.map((t) => t.artifact_type))];
      body.innerHTML = `
        <div class="card">
          <div class="form-row" style="margin-bottom:14px;">
            <select id="tl-ev">
              <option value="">All Evidence Sources</option>
              ${evidenceList.map((e) => `<option value="${escapeHtml(e.evidence_id)}">${escapeHtml(e.evidence_id)} — ${escapeHtml(e.original_filename)}</option>`).join('')}
            </select>
            <select id="tl-atype">
              <option value="">All Artifact Types</option>
              ${artifactTypes.map((at) => `<option>${escapeHtml(at)}</option>`).join('')}
            </select>
            <select id="tl-sev">
              <option value="">All Severities</option>
              <option>High</option><option>Medium</option><option>Low</option><option>Info</option>
            </select>
            <select id="tl-rev">
              <option value="">All Review States</option>
              <option>Confirmed</option><option>Needs Review</option><option>Dismissed</option><option>False Positive</option>
            </select>
            <input id="tl-from" placeholder="From ISO (e.g. 2026-11-28T00:00:00Z)" />
            <input id="tl-to" placeholder="To ISO (e.g. 2026-11-28T23:59:59Z)" />
          </div>
          <div id="tl-table-wrap"></div>
        </div>
      `;

      function drawTimelineRows(rows) {
        const wrap = body.querySelector('#tl-table-wrap');
        if (!rows.length) {
          wrap.innerHTML = '<p class="muted small">No timeline events match the current filters.</p>';
          return;
        }
        wrap.innerHTML = `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Timestamp &amp; Timezone</th><th>Severity</th><th>Source Evidence / Artifact</th><th>Event Description</th><th>Finding / Review</th></tr></thead>
              <tbody>
                ${rows.map((t) => `
                  <tr>
                    <td class="mono small">
                      <strong>${escapeHtml(t.event_timestamp || 'Timestamp Not Present')}</strong>
                      <div class="muted">${escapeHtml(t.timezone_status)}</div>
                    </td>
                    <td>${badgePriority(t.severity)}</td>
                    <td class="mono small">
                      ${escapeHtml(t.evidence_filename || t.source_evidence_id)}<br/>
                      <span class="muted">${escapeHtml(t.source_evidence_id)} / ${escapeHtml(t.artifact_id || '-')} (${escapeHtml(t.artifact_type)})</span>
                    </td>
                    <td>${escapeHtml(t.description)}</td>
                    <td class="small">${t.related_finding_id ? `<span class="mono">${escapeHtml(t.related_finding_id)}</span> (${escapeHtml(t.finding_review_status || 'Needs Review')})` : '<span class="muted">Observed event</span>'}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        `;
      }

      drawTimelineRows(timeline);

      async function filterTimeline() {
        const params = new URLSearchParams();
        const ev = body.querySelector('#tl-ev').value;
        const at = body.querySelector('#tl-atype').value;
        const sv = body.querySelector('#tl-sev').value;
        const rv = body.querySelector('#tl-rev').value;
        const df = body.querySelector('#tl-from').value.trim();
        const dt = body.querySelector('#tl-to').value.trim();
        if (ev) params.set('evidence_id', ev);
        if (at) params.set('artifact_type', at);
        if (sv) params.set('severity', sv);
        if (rv) params.set('review_status', rv);
        if (df) params.set('date_from', df);
        if (dt) params.set('date_to', dt);
        try {
          const res = await apiRequest(`/api/cases/${encodeURIComponent(state.activeCaseId)}/timeline?${params.toString()}`);
          drawTimelineRows(res.timeline);
        } catch (err) { toast(err.message, 'error'); }
      }

      ['#tl-ev', '#tl-atype', '#tl-sev', '#tl-rev'].forEach((s) => { body.querySelector(s).onchange = filterTimeline; });
      ['#tl-from', '#tl-to'].forEach((s) => { body.querySelector(s).oninput = filterTimeline; });
    } else if (activeTab === 'graph') {
      body.innerHTML = `
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Evidence-Backed Relationship Graph</h3>
              <p class="card-subtitle">Click any node or link to inspect the exact supporting Evidence ID and Artifact ID. Connections are never invented.</p>
            </div>
          </div>
          <div class="graph-wrap" id="graph-canvas"></div>
          <div id="graph-detail" style="margin-top:12px;"></div>
        </div>
      `;
      mountRelationshipGraph(
        body.querySelector('#graph-canvas'),
        body.querySelector('#graph-detail'),
        graph.nodes,
        graph.edges
      );
    } else {
      const byType = {};
      const bySev = {};
      for (const t of timeline) {
        byType[t.artifact_type] = (byType[t.artifact_type] || 0) + 1;
        bySev[t.severity] = (bySev[t.severity] || 0) + 1;
      }
      body.innerHTML = `
        <div class="grid-2">
          <div class="card">
            <h3 class="card-title">Timeline Events by Artifact Type</h3>
            <div style="margin-top:12px;">
              ${renderCategoryDistributionSvg(Object.entries(byType).map(([label, value]) => ({ label, value })))}
            </div>
          </div>
          <div class="card">
            <h3 class="card-title">Timeline Events by Severity</h3>
            <div style="margin-top:12px;">
              ${renderCategoryDistributionSvg(Object.entries(bySev).map(([label, value]) => ({ label, value })))}
            </div>
          </div>
        </div>
      `;
    }
  }

  await loadAndRender();
}
