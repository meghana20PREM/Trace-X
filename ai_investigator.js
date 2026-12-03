// AI Investigator view: Start AI Investigation (16-step live progress), Findings, Hypotheses, Run Comparison, AI Q&A Chat
import { apiRequest } from '../api.js';
import { setState, state } from '../state.js';
import {
  badgeCategory,
  badgePriority,
  badgeReview,
  beginnerGuideBanner,
  escapeHtml,
  formatDate,
  openModal,
  toast,
} from '../ui.js';

export async function renderAiInvestigatorView(container) {
  if (!state.activeCaseId) {
    container.innerHTML = '<div class="card"><p class="muted">Select or create a case first to open AI Investigator.</p></div>';
    return;
  }

  let activeRunId = null;
  let pollTimer = null;

  async function loadAndRender() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    try {
      const [detail, aiStatus, msgsRes, cmpRes] = await Promise.all([
        apiRequest(`/api/cases/${encodeURIComponent(state.activeCaseId)}`),
        apiRequest('/api/ai/status'),
        apiRequest(`/api/cases/${encodeURIComponent(state.activeCaseId)}/ai/messages`),
        apiRequest(`/api/cases/${encodeURIComponent(state.activeCaseId)}/runs/compare/latest`),
      ]);
      setState({ caseDetail: detail });
      renderContent(detail, aiStatus, msgsRes.messages, cmpRes);
    } catch (err) {
      if (err.status === 423) {
        container.innerHTML = `<div class="banner banner-warn">🔒 Case ${escapeHtml(state.activeCaseId)} is password-protected. Open it in Investigations to unlock first.</div>`;
      } else {
        container.innerHTML = `<div class="banner banner-danger">${escapeHtml(err.message)}</div>`;
      }
    }
  }

  function renderContent(detail, aiStatus, messages, cmpRes) {
    const c = detail.case;
    const runs = detail.analysis_runs || [];
    const latestRun = runs[0] || null;
    const latestSummary = latestRun && latestRun.summary_json ? JSON.parse(latestRun.summary_json) : {};
    const specialistOutputs = latestSummary.specialist_outputs || {};

    container.innerHTML = `
      ${beginnerGuideBanner(
        state.uiMode,
        'AI Investigator Workflow',
        'Click "Start AI Investigation" to verify evidence integrity, extract artifacts, match synthetic IOCs, run deterministic rules, build a timeline, and generate advisory AI interpretations. Every finding links back to its exact Evidence ID and source location.'
      )}

      <div class="card">
        <div class="between">
          <div>
            <h2 class="card-title">AI Investigation Orchestrator — <span class="mono">${escapeHtml(c.case_id)}</span></h2>
            <p class="card-subtitle">${escapeHtml(aiStatus.engine.architecture)} • ${escapeHtml(aiStatus.engine.local_grounded_engine)}</p>
          </div>
          <div class="flex">
            <button class="btn btn-primary btn-lg" id="btn-start-ai-full" type="button">🚀 Start AI Investigation</button>
            <button class="btn" id="btn-start-ai-inc" type="button">Analyze Only New Info</button>
          </div>
        </div>

        <div id="ai-progress-box" style="margin-top:14px;display:${latestRun && latestRun.status === 'running' ? 'block' : 'none'};">
          <div class="between small" style="margin-bottom:5px;">
            <strong id="ai-prog-label">${latestRun ? escapeHtml(latestRun.step_label) : 'Initializing...'}</strong>
            <span id="ai-prog-pct">${latestRun ? `${latestRun.current_step}/${latestRun.total_steps}` : '0/16'}</span>
          </div>
          <div class="progress-track"><div class="progress-fill" id="ai-prog-fill" style="width:${latestRun ? Math.round((latestRun.current_step / 16) * 100) : 0}%"></div></div>
        </div>

        <div class="banner banner-warn" style="margin-top:14px;margin-bottom:0;">
          <strong>Advisory &amp; Evidence-Grounded Policy:</strong> Observed Facts and Deterministic Alerts are separated from AI Interpretations, Hypotheses, and Recommendations. Heuristic priority scores (0-100) are explainable risk indicators, not probabilities of compromise.
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Ask AI Investigator (Case-Grounded Q&amp;A)</h3>
              <p class="card-subtitle">Restricted strictly to ${escapeHtml(c.case_id)} • Prompt-injection defended</p>
            </div>
          </div>
          <div class="chat-box" id="ai-chat-box">
            ${messages.length ? messages.map((m) => `
              <div class="chat-msg ${m.role}">
                <div class="between small" style="margin-bottom:4px;">
                  <strong>${escapeHtml(m.specialist_module)}</strong>
                  <span class="muted">${formatDate(m.created_at)}</span>
                </div>
                <div>${escapeHtml(m.content)}</div>
                ${m.citations_json && JSON.parse(m.citations_json).length ? `
                  <div class="small muted" style="margin-top:6px;border-top:1px solid var(--border);padding-top:5px;">
                    <strong>Citations:</strong> ${JSON.parse(m.citations_json).map((ct) => `<span class="mono">${escapeHtml(ct.evidence_id)}/${escapeHtml(ct.artifact_id || '')} (${escapeHtml(ct.source_path || '')})</span>`).join(' • ')}
                  </div>
                ` : ''}
              </div>
            `).join('') : '<p class="muted small">Ask about findings, IOC matches, timeline events, missing evidence, hypotheses, or differences from previous runs.</p>'}
          </div>
          <form id="ai-chat-form" class="flex" style="flex-wrap:nowrap;">
            <input id="ai-question-input" placeholder="e.g. What IOCs were found and which evidence proves persistence?" required />
            <button class="btn btn-primary" type="submit">Ask AI</button>
          </form>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">10 Logical Specialist Modules</h3>
              <p class="card-subtitle">Coordinated by the single Central AI Orchestrator</p>
            </div>
          </div>
          <div style="max-height:460px;overflow-y:auto;display:flex;flex-direction:column;gap:8px;">
            ${aiStatus.specialist_modules.map((mod) => `
              <div style="background:var(--bg-navy);border:1px solid var(--border);border-radius:8px;padding:9px 11px;">
                <div class="between">
                  <strong>${escapeHtml(mod.name)}</strong>
                  <span class="badge ${specialistOutputs[mod.name] ? 'badge-ok' : 'badge-neutral'}">${specialistOutputs[mod.name] ? 'Active' : 'Ready'}</span>
                </div>
                <div class="small muted" style="margin-top:3px;">${escapeHtml(specialistOutputs[mod.name] || mod.role)}</div>
              </div>
            `).join('')}
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Source-Linked Findings (${detail.findings.length})</h3>
            <p class="card-subtitle">Previous findings are preserved across runs; inspect source provenance and review status</p>
          </div>
          <select id="fnd-filter-cat" style="width:auto;">
            <option value="">All Categories</option>
            <option>Deterministic Alert</option>
            <option>Observed Fact</option>
            <option>AI Interpretation</option>
            <option>Recommendation</option>
          </select>
        </div>
        <div id="findings-list-wrap"></div>
      </div>

      <div class="grid-2">
        <div class="card">
          <h3 class="card-title">Competing Hypotheses (${detail.hypotheses.length})</h3>
          <div style="margin-top:10px;display:flex;flex-direction:column;gap:10px;">
            ${detail.hypotheses.length ? detail.hypotheses.map((h) => `
              <div class="banner banner-info" style="margin-bottom:0;">
                <strong>${escapeHtml(h.title)}</strong>
                <div class="small" style="margin-top:4px;">${escapeHtml(h.statement)}</div>
                <div class="small muted" style="margin-top:4px;"><strong>Assessment:</strong> ${escapeHtml(h.assessment_label)}</div>
              </div>
            `).join('') : '<p class="muted small">Run AI Investigation to generate and compare competing hypotheses.</p>'}
          </div>
        </div>

        <div class="card">
          <h3 class="card-title">Previous vs Latest Analysis Comparison</h3>
          ${cmpRes.comparison_available ? `
            <div class="small" style="margin-top:10px;">
              <p><strong>Latest Run:</strong> v${cmpRes.latest_run.analysis_version} (${escapeHtml(cmpRes.latest_run.run_mode)}) — ${cmpRes.latest_findings.length} new finding(s) added.</p>
              ${cmpRes.previous_run ? `<p><strong>Previous Run:</strong> v${cmpRes.previous_run.analysis_version} (${escapeHtml(cmpRes.previous_run.run_mode)}) — ${cmpRes.previous_findings.length} finding(s).</p>` : '<p class="muted">Only one completed analysis run exists so far. Add new information and run incremental analysis to compare.</p>'}
            </div>
          ` : '<p class="muted small" style="margin-top:10px;">No completed runs to compare yet.</p>'}
        </div>
      </div>
    `;

    function renderFindingsTable(catFilter = '') {
      const wrap = container.querySelector('#findings-list-wrap');
      const items = detail.findings.filter((f) => !catFilter || f.finding_category === catFilter);
      if (!items.length) {
        wrap.innerHTML = '<p class="muted small">No findings yet. Upload evidence and click Start AI Investigation.</p>';
        return;
      }
      wrap.innerHTML = `
        <div class="table-wrap">
          <table>
            <thead><tr><th>ID / Ver</th><th>Category</th><th>Finding</th><th>Priority Score</th><th>Evidence Source</th><th>Review Status</th><th>Actions</th></tr></thead>
            <tbody>
              ${items.map((f, idx) => `
                <tr>
                  <td class="mono small">${escapeHtml(f.finding_id)}<br/><span class="muted">v${f.analysis_version}</span></td>
                  <td>${badgeCategory(f.finding_category)}</td>
                  <td>
                    <strong>${escapeHtml(f.title)}</strong>
                    <div class="small muted" style="margin-top:3px;">${escapeHtml(f.description.slice(0, 180))}${f.description.length > 180 ? '...' : ''}</div>
                    ${state.uiMode === 'beginner' && f.why_it_matters ? `<div class="small" style="color:var(--accent-cyan);margin-top:3px;">Why it matters: ${escapeHtml(f.why_it_matters)}</div>` : ''}
                  </td>
                  <td>${badgePriority(f.priority_band)} <strong class="mono">${f.priority_score}/100</strong></td>
                  <td class="mono small">
                    ${escapeHtml(f.evidence_id || 'N/A')} / ${escapeHtml(f.artifact_id || 'N/A')}<br/>
                    <span class="muted">${escapeHtml(f.source_path || '')}</span>
                    ${state.uiMode === 'advanced' ? `<br/><span class="muted">Rule: ${escapeHtml(f.rule_id || '-')} | Time: ${escapeHtml(f.event_timestamp || 'N/A')}</span>` : ''}
                  </td>
                  <td>${badgeReview(f.review_status)}</td>
                  <td><button class="btn btn-sm inspect-fnd-btn" data-fid="${escapeHtml(f.finding_id)}" type="button">Inspect &amp; Review</button></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      `;

      wrap.querySelectorAll('.inspect-fnd-btn').forEach((btn) => {
        btn.onclick = () => {
          const f = detail.findings.find((x) => x.finding_id === btn.dataset.fid);
          if (!f) return;
          const factors = JSON.parse(f.scoring_factors_json || '[]');
          openModal(
            `Finding ${f.finding_id} — Provenance & Review`,
            `
              <div class="flex" style="margin-bottom:10px;">${badgeCategory(f.finding_category)} ${badgePriority(f.priority_band)} <strong class="mono">Score: ${f.priority_score}/100 (Heuristic Risk Indicator)</strong></div>
              <h4>${escapeHtml(f.title)}</h4>
              <p>${escapeHtml(f.description)}</p>
              <div class="banner banner-info"><strong>Why It Matters:</strong> ${escapeHtml(f.why_it_matters || 'N/A')}</div>
              <div class="small mono" style="margin-bottom:10px;">
                Evidence ID: ${escapeHtml(f.evidence_id || 'N/A')} | Artifact ID: ${escapeHtml(f.artifact_id || 'N/A')}<br/>
                Source Location: ${escapeHtml(f.source_path || 'N/A')} | Timestamp: ${escapeHtml(f.event_timestamp || 'N/A')}<br/>
                Matched IOC: ${escapeHtml(f.matched_ioc || 'None')} | Rule ID: ${escapeHtml(f.rule_id || 'N/A')}
                ${f.related_finding_id ? `<br/>Linked Previous Finding: ${escapeHtml(f.related_finding_id)}` : ''}
              </div>
              <h4>Explainable Scoring Breakdown</h4>
              <ul class="small">
                ${factors.map((sf) => `<li><strong>${escapeHtml(sf.factor)} (+${sf.points}):</strong> ${escapeHtml(sf.detail)}</li>`).join('') || '<li>No scoring factors recorded.</li>'}
              </ul>
              <form id="review-fnd-form" style="margin-top:14px;border-top:1px solid var(--border);padding-top:12px;">
                <div class="form-row">
                  <div class="form-group">
                    <label>Investigator Review Status</label>
                    <select id="rev-status">
                      ${['Confirmed', 'Needs Review', 'Dismissed', 'False Positive'].map((s) => `<option ${f.review_status === s ? 'selected' : ''}>${s}</option>`).join('')}
                    </select>
                  </div>
                </div>
                <div class="form-group">
                  <label>Review Notes</label>
                  <textarea id="rev-notes" rows="2">${escapeHtml(f.review_notes || '')}</textarea>
                </div>
                <button class="btn btn-primary" type="submit">Save Investigator Decision</button>
              </form>
            `
          );
          document.getElementById('review-fnd-form').onsubmit = async (e) => {
            e.preventDefault();
            try {
              await apiRequest(`/api/cases/${encodeURIComponent(c.case_id)}/findings/${encodeURIComponent(f.finding_id)}/review`, {
                method: 'PATCH',
                body: JSON.stringify({
                  review_status: document.getElementById('rev-status').value,
                  review_notes: document.getElementById('rev-notes').value.trim(),
                }),
              });
              toast('Review status saved.', 'success');
              document.getElementById('modal-close-btn').click();
              loadAndRender();
            } catch (err) { toast(err.message, 'error'); }
          };
        };
      });
    }

    renderFindingsTable();
    container.querySelector('#fnd-filter-cat').onchange = (e) => renderFindingsTable(e.target.value);

    async function launchInvestigation(run_mode) {
      try {
        const res = await apiRequest(`/api/cases/${encodeURIComponent(c.case_id)}/investigate`, {
          method: 'POST',
          body: JSON.stringify({ run_mode, run_async: true }),
        });
        activeRunId = res.run_id;
        const pBox = container.querySelector('#ai-progress-box');
        pBox.style.display = 'block';
        toast(`Started AI Investigation (${run_mode}) — ${activeRunId}`, 'info');
        pollTimer = setInterval(async () => {
          try {
            const st = await apiRequest(`/api/cases/${encodeURIComponent(c.case_id)}/runs/${encodeURIComponent(activeRunId)}`);
            const r = st.run;
            container.querySelector('#ai-prog-label').textContent = r.step_label || r.status;
            container.querySelector('#ai-prog-pct').textContent = `${r.current_step}/${r.total_steps}`;
            container.querySelector('#ai-prog-fill').style.width = `${Math.round((r.current_step / r.total_steps) * 100)}%`;
            if (r.status === 'completed') {
              clearInterval(pollTimer);
              pollTimer = null;
              toast('AI Investigation completed!', 'success');
              loadAndRender();
            } else if (r.status === 'failed') {
              clearInterval(pollTimer);
              pollTimer = null;
              toast(`Analysis failed: ${r.error_message}`, 'error');
            }
          } catch (_) {}
        }, 450);
      } catch (err) {
        toast(err.message, 'error');
      }
    }

    container.querySelector('#btn-start-ai-full').onclick = () => launchInvestigation('full');
    container.querySelector('#btn-start-ai-inc').onclick = () => launchInvestigation('incremental');

    container.querySelector('#ai-chat-form').onsubmit = async (e) => {
      e.preventDefault();
      const inp = container.querySelector('#ai-question-input');
      const q = inp.value.trim();
      if (!q) return;
      inp.value = '';
      try {
        await apiRequest(`/api/cases/${encodeURIComponent(c.case_id)}/ai/ask`, {
          method: 'POST',
          body: JSON.stringify({ question: q }),
        });
        loadAndRender();
      } catch (err) {
        toast(err.message, 'error');
      }
    };
  }

  await loadAndRender();
}
