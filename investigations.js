// Investigations view: Case creation, editing with revisions, permissions, case password unlock, entities, and continuous Add Information
import { apiRequest } from '../api.js';
import { setState, state } from '../state.js';
import {
  badgePriority,
  beginnerGuideBanner,
  closeModal,
  escapeHtml,
  formatDate,
  openModal,
  toast,
} from '../ui.js';

export async function renderInvestigationsView(container, helpers, opts = {}) {
  let showCreateForm = Boolean(opts.openCreate);
  let detailTab = opts.tab || 'overview'; // overview | add_info | revisions | permissions | entities

  async function loadAndRender() {
    try {
      const listRes = await apiRequest('/api/cases');
      setState({ cases: listRes.cases });
      if (!state.activeCaseId && listRes.cases.length && !showCreateForm) {
        setState({ activeCaseId: listRes.cases[0].case_id });
      }
    } catch (err) {
      toast(err.message, 'error');
    }

    if (showCreateForm) {
      renderCreateForm();
      return;
    }

    if (!state.activeCaseId) {
      container.innerHTML = `
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Investigations</h3>
            <button class="btn btn-primary" id="btn-open-create" type="button">+ Create Investigation</button>
          </div>
          <p class="muted">No cases available yet. Create your first investigation to begin forensic analysis.</p>
        </div>
      `;
      container.querySelector('#btn-open-create').onclick = () => { showCreateForm = true; renderCreateForm(); };
      return;
    }

    // Load selected case detail (may return 423 if locked by additional case password)
    try {
      const detail = await apiRequest(`/api/cases/${encodeURIComponent(state.activeCaseId)}`);
      setState({ caseDetail: detail });
      renderCaseWorkspace(detail);
    } catch (err) {
      if (err.status === 423) {
        renderUnlockScreen(state.activeCaseId, err.message);
      } else {
        container.innerHTML = `
          <div class="card">
            <div class="between">
              <h3 class="card-title">Case Access</h3>
              <button class="btn btn-primary" id="btn-open-create-2" type="button">+ Create Investigation</button>
            </div>
            <div class="banner banner-danger" style="margin-top:12px;">${escapeHtml(err.message)}</div>
          </div>
        `;
        container.querySelector('#btn-open-create-2').onclick = () => { showCreateForm = true; renderCreateForm(); };
      }
    }
  }

  function renderUnlockScreen(caseId, msg) {
    container.innerHTML = `
      <div class="card" style="max-width:520px;margin:20px auto;">
        <h3 class="card-title">🔒 Sensitive Case Password Required</h3>
        <p class="muted small" style="margin-top:6px;">${escapeHtml(msg)}</p>
        <form id="unlock-case-form" style="margin-top:14px;">
          <div class="form-group">
            <label>Case Password for ${escapeHtml(caseId)}</label>
            <input id="unlock-pw" type="password" required placeholder="Enter additional case password" />
          </div>
          <div class="flex">
            <button class="btn btn-primary" type="submit">Unlock Case</button>
            <button class="btn" id="unlock-new-btn" type="button">+ New Investigation</button>
          </div>
        </form>
      </div>
    `;
    container.querySelector('#unlock-case-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await apiRequest(`/api/cases/${encodeURIComponent(caseId)}/unlock`, {
          method: 'POST',
          body: JSON.stringify({ case_password: container.querySelector('#unlock-pw').value }),
        });
        toast(`Case ${caseId} unlocked for this session.`, 'success');
        loadAndRender();
      } catch (err) {
        toast(err.message, 'error');
      }
    };
    container.querySelector('#unlock-new-btn').onclick = () => { showCreateForm = true; renderCreateForm(); };
  }

  function renderCreateForm() {
    const today = new Date().toISOString().slice(0, 10);
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Create New Investigation</h3>
            <p class="card-subtitle">Case ID is automatically generated and all changes are tracked in revision history.</p>
          </div>
          <button class="btn" id="cancel-create-btn" type="button">Back to Case</button>
        </div>
        <form id="create-case-form">
          <div class="form-row">
            <div class="form-group"><label>Investigation Title *</label><input id="c-title" required placeholder="e.g. Suspicious SSH &amp; Beacon Activity on Finance Host" /></div>
            <div class="form-group"><label>Incident Category *</label><input id="c-cat" required placeholder="e.g. Unauthorized Access / C2 Beacon" /></div>
          </div>
          <div class="form-group"><label>Case Description *</label><textarea id="c-desc" rows="3" required placeholder="Describe the suspected incident scope, systems, and authorization basis..."></textarea></div>
          <div class="form-row">
            <div class="form-group"><label>Lead Investigator *</label><input id="c-lead" required value="${escapeHtml(state.user?.full_name || '')}" /></div>
            <div class="form-group"><label>Organization / Department *</label><input id="c-org" required placeholder="e.g. Corporate Security / Finance IT" /></div>
            <div class="form-group"><label>Assigned Team Usernames (comma-separated)</label><input id="c-team" placeholder="e.g. investigator, viewer" /></div>
          </div>
          <div class="form-row">
            <div class="form-group"><label>Investigation Start Date *</label><input id="c-start" type="date" required value="${today}" /></div>
            <div class="form-group"><label>Incident Date &amp; Time (optional, include timezone/UTC)</label><input id="c-incdt" placeholder="2026-11-28T02:11:00Z" /></div>
            <div class="form-group">
              <label>Priority</label>
              <select id="c-prio"><option>Critical</option><option>High</option><option selected>Medium</option><option>Low</option></select>
            </div>
            <div class="form-group">
              <label>Initial Status</label>
              <select id="c-status"><option selected>New</option><option>In Progress</option><option>Evidence Collection</option><option>Analysis</option><option>Under Review</option></select>
            </div>
          </div>
          <div class="form-row">
            <div class="form-group"><label>Initial Observations</label><textarea id="c-obs" rows="2" placeholder="Initial triage notes..."></textarea></div>
            <div class="form-group"><label>Additional Notes</label><textarea id="c-notes" rows="2" placeholder="Scope constraints or chain-of-custody remarks..."></textarea></div>
          </div>
          <div class="form-group" style="max-width:420px;">
            <label>Optional Additional Case Password (for sensitive cases)</label>
            <input id="c-pw" type="password" placeholder="Leave blank for standard RBAC, or min 6 chars" />
          </div>
          <button class="btn btn-primary btn-lg" type="submit">Create Investigation Case</button>
        </form>
      </div>
    `;
    container.querySelector('#cancel-create-btn').onclick = () => { showCreateForm = false; loadAndRender(); };
    container.querySelector('#create-case-form').onsubmit = async (e) => {
      e.preventDefault();
      const teamRaw = container.querySelector('#c-team').value.trim();
      const assigned_team = teamRaw ? teamRaw.split(',').map((s) => s.trim()).filter(Boolean) : [];
      const case_password = container.querySelector('#c-pw').value || null;
      try {
        const res = await apiRequest('/api/cases', {
          method: 'POST',
          body: JSON.stringify({
            title: container.querySelector('#c-title').value.trim(),
            description: container.querySelector('#c-desc').value.trim(),
            incident_category: container.querySelector('#c-cat').value.trim(),
            lead_investigator: container.querySelector('#c-lead').value.trim(),
            assigned_team,
            investigation_start_date: container.querySelector('#c-start').value,
            incident_datetime: container.querySelector('#c-incdt').value.trim() || null,
            organization: container.querySelector('#c-org').value.trim(),
            priority: container.querySelector('#c-prio').value,
            status: container.querySelector('#c-status').value,
            initial_observations: container.querySelector('#c-obs').value.trim(),
            additional_notes: container.querySelector('#c-notes').value.trim(),
            case_password,
          }),
        });
        toast(`Created ${res.case.case_id}`, 'success');
        setState({ activeCaseId: res.case.case_id });
        showCreateForm = false;
        loadAndRender();
      } catch (err) {
        toast(err.message, 'error');
      }
    };
  }

  function renderCaseWorkspace(detail) {
    const c = detail.case;
    container.innerHTML = `
      ${beginnerGuideBanner(
        state.uiMode,
        'Managing Your Case',
        'Every edit creates a revision snapshot so no history is lost. Use "Add Information" anytime to attach new developments, notes, or evidence and choose whether to analyze only the new info or reanalyze the entire case.'
      )}

      <div class="card">
        <div class="between">
          <div>
            <div class="flex">
              <span class="mono badge badge-info">${escapeHtml(c.case_id)}</span>
              ${badgePriority(c.priority)}
              <span class="badge badge-neutral">${escapeHtml(c.status)}</span>
              ${c.is_password_protected ? '<span class="badge badge-medium">🔒 Case Password Layer</span>' : ''}
              <span class="small muted">Rev ${c.current_revision} | Analysis v${c.latest_analysis_version}</span>
            </div>
            <h2 style="margin:8px 0 4px;font-size:20px;">${escapeHtml(c.title)}</h2>
            <p class="muted small" style="margin:0;">${escapeHtml(c.incident_category)} • ${escapeHtml(c.organization)} • Lead: ${escapeHtml(c.lead_investigator)}</p>
          </div>
          <div class="flex">
            <button class="btn btn-primary" id="ws-start-ai" type="button">⚡ AI Investigator</button>
            <button class="btn" id="ws-evidence-btn" type="button">📁 Evidence (${detail.evidence.length})</button>
            <button class="btn" id="ws-reports-btn" type="button">📄 Reports</button>
            <button class="btn" id="ws-new-case-btn" type="button">+ New Case</button>
          </div>
        </div>

        <div class="tabs" style="margin-top:16px;">
          <button class="tab-btn ${detailTab === 'overview' ? 'active' : ''}" data-tab="overview" type="button">Overview &amp; Edit</button>
          <button class="tab-btn ${detailTab === 'add_info' ? 'active' : ''}" data-tab="add_info" type="button">➕ Add Information (${detail.info_entries.length})</button>
          <button class="tab-btn ${detailTab === 'entities' ? 'active' : ''}" data-tab="entities" type="button">Entities &amp; Notes (${detail.entities.length + detail.notes.length})</button>
          <button class="tab-btn ${detailTab === 'revisions' ? 'active' : ''}" data-tab="revisions" type="button">Revision History (${detail.revisions.length})</button>
          <button class="tab-btn ${detailTab === 'permissions' ? 'active' : ''}" data-tab="permissions" type="button">Security &amp; Team Access</button>
        </div>

        <div id="case-tab-body"></div>
      </div>
    `;

    container.querySelector('#ws-start-ai').onclick = () => helpers.navigate('ai');
    container.querySelector('#ws-evidence-btn').onclick = () => helpers.navigate('evidence');
    container.querySelector('#ws-reports-btn').onclick = () => helpers.navigate('reports');
    container.querySelector('#ws-new-case-btn').onclick = () => { showCreateForm = true; renderCreateForm(); };
    container.querySelectorAll('.tab-btn').forEach((b) => {
      b.onclick = () => { detailTab = b.dataset.tab; renderTabBody(detail); };
    });

    renderTabBody(detail);
  }

  function renderTabBody(detail) {
    container.querySelectorAll('.tab-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.tab === detailTab);
    });
    const body = container.querySelector('#case-tab-body');
    const c = detail.case;

    if (detailTab === 'overview') {
      body.innerHTML = `
        <form id="edit-case-form">
          <div class="form-row">
            <div class="form-group"><label>Title</label><input id="u-title" value="${escapeHtml(c.title)}" /></div>
            <div class="form-group"><label>Incident Category</label><input id="u-cat" value="${escapeHtml(c.incident_category)}" /></div>
            <div class="form-group"><label>Organization</label><input id="u-org" value="${escapeHtml(c.organization)}" /></div>
          </div>
          <div class="form-group"><label>Description</label><textarea id="u-desc" rows="3">${escapeHtml(c.description)}</textarea></div>
          <div class="form-row">
            <div class="form-group"><label>Lead Investigator</label><input id="u-lead" value="${escapeHtml(c.lead_investigator)}" /></div>
            <div class="form-group"><label>Incident Date/Time</label><input id="u-incdt" value="${escapeHtml(c.incident_datetime || '')}" /></div>
            <div class="form-group">
              <label>Priority</label>
              <select id="u-prio">
                ${['Critical', 'High', 'Medium', 'Low'].map((p) => `<option ${c.priority === p ? 'selected' : ''}>${p}</option>`).join('')}
              </select>
            </div>
            <div class="form-group">
              <label>Case Status</label>
              <select id="u-status">
                ${['New', 'In Progress', 'Under Review', 'Evidence Collection', 'Analysis', 'Completed', 'Archived'].map((s) => `<option ${c.status === s ? 'selected' : ''}>${s}</option>`).join('')}
              </select>
            </div>
          </div>
          <div class="form-row">
            <div class="form-group"><label>Initial Observations</label><textarea id="u-obs" rows="2">${escapeHtml(c.initial_observations)}</textarea></div>
            <div class="form-group"><label>Additional Notes</label><textarea id="u-notes" rows="2">${escapeHtml(c.additional_notes)}</textarea></div>
          </div>
          <div class="form-group"><label>Revision Change Summary (saved in audit &amp; revision history) *</label><input id="u-summary" required value="Updated investigation details" /></div>
          <button class="btn btn-primary" type="submit">Save Changes (Preserve Revision)</button>
        </form>
      `;
      body.querySelector('#edit-case-form').onsubmit = async (e) => {
        e.preventDefault();
        try {
          await apiRequest(`/api/cases/${encodeURIComponent(c.case_id)}`, {
            method: 'PATCH',
            body: JSON.stringify({
              title: body.querySelector('#u-title').value.trim(),
              incident_category: body.querySelector('#u-cat').value.trim(),
              organization: body.querySelector('#u-org').value.trim(),
              description: body.querySelector('#u-desc').value.trim(),
              lead_investigator: body.querySelector('#u-lead').value.trim(),
              incident_datetime: body.querySelector('#u-incdt').value.trim() || null,
              priority: body.querySelector('#u-prio').value,
              status: body.querySelector('#u-status').value,
              initial_observations: body.querySelector('#u-obs').value.trim(),
              additional_notes: body.querySelector('#u-notes').value.trim(),
              change_summary: body.querySelector('#u-summary').value.trim() || 'Case updated',
            }),
          });
          toast('Case updated and revision preserved.', 'success');
          loadAndRender();
        } catch (err) {
          toast(err.message, 'error');
        }
      };
    } else if (detailTab === 'add_info') {
      body.innerHTML = `
        <div class="banner banner-info">
          <strong>Continuous Investigation Workflow:</strong> Add new notes, observations, IOCs, witness statements, or new evidence files at any stage. Previous findings are never deleted.
        </div>
        <form id="add-info-form" class="card" style="background:var(--bg-navy);">
          <div class="form-row">
            <div class="form-group">
              <label>Information Entry Type</label>
              <select id="ai-type">
                <option>New Investigation Note</option>
                <option>New Observation</option>
                <option>New Evidence / Log File</option>
                <option>New Network Record</option>
                <option>New Registry Export</option>
                <option>New IOC Information</option>
                <option>Authorized Witness / Examiner Statement</option>
                <option>New Incident Development</option>
                <option>New Question for AI Investigator</option>
              </select>
            </div>
            <div class="form-group">
              <label>Source</label>
              <input id="ai-source" value="Investigator Update" />
            </div>
            <div class="form-group">
              <label>Related Finding (optional)</label>
              <select id="ai-rel-fnd">
                <option value="">None</option>
                ${detail.findings.map((f) => `<option value="${escapeHtml(f.finding_id)}">${escapeHtml(f.finding_id)} — ${escapeHtml(f.title.slice(0, 40))}</option>`).join('')}
              </select>
            </div>
          </div>
          <div class="form-group">
            <label>Information / Description *</label>
            <textarea id="ai-desc" rows="3" required placeholder="Describe the new development, observation, or artifact context..."></textarea>
          </div>
          <div class="form-row">
            <div class="form-group">
              <label>Attach Additional Evidence File (optional)</label>
              <input id="ai-file" type="file" />
            </div>
            <div class="form-group">
              <label>Immediate Analysis Action</label>
              <select id="ai-action">
                <option value="save_only">1. Save without starting analysis</option>
                <option value="analyze_new">2. Save &amp; Analyze ONLY the new information</option>
                <option value="analyze_all">3. Save &amp; Reanalyze the ENTIRE case</option>
              </select>
            </div>
          </div>
          <button class="btn btn-primary" type="submit">Submit New Information</button>
        </form>

        <h4 style="margin:14px 0 8px;">Recorded Information Entries (${detail.info_entries.length})</h4>
        ${detail.info_entries.length ? `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Entry ID</th><th>Type</th><th>Description</th><th>Evidence</th><th>Action</th><th>Added By / Time</th></tr></thead>
              <tbody>
                ${detail.info_entries.map((en) => `
                  <tr>
                    <td class="mono small">${escapeHtml(en.entry_id)}</td>
                    <td><span class="badge badge-info">${escapeHtml(en.entry_type)}</span></td>
                    <td>${escapeHtml(en.description)}<br/><span class="small muted">Source: ${escapeHtml(en.source)} | ${escapeHtml(en.revision_info)}</span></td>
                    <td class="mono small">${escapeHtml(en.uploaded_evidence_id || '-')}</td>
                    <td class="small">${escapeHtml(en.analysis_action)}</td>
                    <td class="small">${escapeHtml(en.added_by_username)}<br/><span class="mono muted">${formatDate(en.created_at)}</span></td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        ` : '<p class="muted small">No continuous information entries yet.</p>'}
      `;
      body.querySelector('#add-info-form').onsubmit = async (e) => {
        e.preventDefault();
        const fd = new FormData();
        fd.append('entry_type', body.querySelector('#ai-type').value);
        fd.append('description', body.querySelector('#ai-desc').value.trim());
        fd.append('source', body.querySelector('#ai-source').value.trim());
        fd.append('related_finding_id', body.querySelector('#ai-rel-fnd').value);
        fd.append('analysis_action', body.querySelector('#ai-action').value);
        const fInput = body.querySelector('#ai-file');
        if (fInput.files && fInput.files[0]) {
          fd.append('file', fInput.files[0]);
        }
        try {
          const res = await apiRequest(`/api/cases/${encodeURIComponent(c.case_id)}/add-info`, {
            method: 'POST',
            body: fd,
          });
          toast(`Saved entry ${res.entry_id}${res.analysis_run_id ? ` — started analysis ${res.analysis_run_id}` : ''}`, 'success');
          if (res.analysis_run_id) {
            setTimeout(() => loadAndRender(), 1200);
          } else {
            loadAndRender();
          }
        } catch (err) {
          toast(err.message, 'error');
        }
      };
    } else if (detailTab === 'entities') {
      body.innerHTML = `
        <div class="grid-2">
          <div>
            <h4>Authorized Suspects / Entities</h4>
            <form id="entity-form" style="margin-bottom:12px;">
              <div class="form-row">
                <div class="form-group"><label>Entity Type</label><select id="ent-type"><option>Host / Endpoint</option><option>User Account</option><option>External IP / Domain</option><option>Authorized Suspect</option><option>Service / Process</option></select></div>
                <div class="form-group"><label>Name *</label><input id="ent-name" required /></div>
              </div>
              <div class="form-row">
                <div class="form-group"><label>Identifier (IP/Hash/SID)</label><input id="ent-ident" /></div>
                <div class="form-group"><label>Legal / Policy Authorization Basis</label><input id="ent-auth" placeholder="e.g. Corporate IR Ticket #402" /></div>
              </div>
              <button class="btn btn-primary btn-sm" type="submit">Add Entity</button>
            </form>
            ${detail.entities.map((ent) => `
              <div class="banner banner-info" style="margin-bottom:8px;">
                <strong>${escapeHtml(ent.entity_type)}:</strong> ${escapeHtml(ent.name)} <span class="mono small">${escapeHtml(ent.identifier)}</span>
                ${ent.authorization_basis ? `<div class="small muted">Basis: ${escapeHtml(ent.authorization_basis)}</div>` : ''}
              </div>
            `).join('') || '<p class="muted small">No entities added.</p>'}
          </div>

          <div>
            <h4>Investigation Notes</h4>
            <form id="note-form" style="margin-bottom:12px;">
              <div class="form-group"><label>Note Type</label><select id="note-type"><option>Investigation Note</option><option>Observation</option><option>Examiner Decision</option></select></div>
              <div class="form-group"><label>Content *</label><textarea id="note-text" rows="2" required></textarea></div>
              <button class="btn btn-primary btn-sm" type="submit">Add Note</button>
            </form>
            ${detail.notes.map((n) => `
              <div class="banner banner-ok" style="margin-bottom:8px;">
                <div class="between small"><strong>${escapeHtml(n.note_type)}</strong><span class="muted">${escapeHtml(n.added_by_username)} • ${formatDate(n.created_at)}</span></div>
                <div style="margin-top:4px;">${escapeHtml(n.content)}</div>
              </div>
            `).join('') || '<p class="muted small">No notes recorded.</p>'}
          </div>
        </div>
      `;
      body.querySelector('#entity-form').onsubmit = async (e) => {
        e.preventDefault();
        try {
          await apiRequest(`/api/cases/${encodeURIComponent(c.case_id)}/entities`, {
            method: 'POST',
            body: JSON.stringify({
              entity_type: body.querySelector('#ent-type').value,
              name: body.querySelector('#ent-name').value.trim(),
              identifier: body.querySelector('#ent-ident').value.trim(),
              authorization_basis: body.querySelector('#ent-auth').value.trim(),
            }),
          });
          toast('Entity added.', 'success');
          loadAndRender();
        } catch (err) { toast(err.message, 'error'); }
      };
      body.querySelector('#note-form').onsubmit = async (e) => {
        e.preventDefault();
        try {
          await apiRequest(`/api/cases/${encodeURIComponent(c.case_id)}/notes`, {
            method: 'POST',
            body: JSON.stringify({
              note_type: body.querySelector('#note-type').value,
              content: body.querySelector('#note-text').value.trim(),
            }),
          });
          toast('Note saved permanently.', 'success');
          loadAndRender();
        } catch (err) { toast(err.message, 'error'); }
      };
    } else if (detailTab === 'revisions') {
      body.innerHTML = `
        <div class="table-wrap">
          <table>
            <thead><tr><th>Rev #</th><th>Changed By</th><th>Timestamp</th><th>Summary</th><th>Snapshot Diff</th></tr></thead>
            <tbody>
              ${detail.revisions.map((r, idx) => `
                <tr>
                  <td><strong>v${r.revision_number}</strong></td>
                  <td>${escapeHtml(r.changed_by_username)}</td>
                  <td class="mono small">${formatDate(r.changed_at)}</td>
                  <td>${escapeHtml(r.change_summary)}</td>
                  <td><button class="btn btn-sm view-rev-btn" data-idx="${idx}" type="button">Inspect Snapshot</button></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      `;
      body.querySelectorAll('.view-rev-btn').forEach((b) => {
        b.onclick = () => {
          const r = detail.revisions[Number(b.dataset.idx)];
          openModal(
            `Revision v${r.revision_number} Snapshot`,
            `<p class="small muted">${escapeHtml(r.change_summary)}</p>
             <h4>New Snapshot</h4><pre class="mono" style="white-space:pre-wrap;background:var(--bg-navy);padding:10px;border-radius:8px;">${escapeHtml(JSON.stringify(JSON.parse(r.new_snapshot_json || '{}'), null, 2))}</pre>
             <h4>Previous Snapshot</h4><pre class="mono" style="white-space:pre-wrap;background:var(--bg-navy);padding:10px;border-radius:8px;">${escapeHtml(JSON.stringify(JSON.parse(r.previous_snapshot_json || '{}'), null, 2))}</pre>`
          );
        };
      });
    } else if (detailTab === 'permissions') {
      body.innerHTML = `
        <div class="grid-2">
          <div>
            <h4>Case Access Permissions</h4>
            <form id="perm-form" class="form-row" style="margin-bottom:12px;">
              <input id="perm-user" placeholder="Username (e.g. investigator)" required />
              <select id="perm-role">
                <option>Viewer</option><option selected>Investigator</option><option>Senior Investigator</option>
              </select>
              <button class="btn btn-primary btn-sm" type="submit">Assign / Update Role</button>
            </form>
            <table>
              <thead><tr><th>User</th><th>Case Role</th><th>Status</th><th>Action</th></tr></thead>
              <tbody>
                ${detail.permissions.map((p) => `
                  <tr>
                    <td>${escapeHtml(p.username)} <span class="small muted">(${escapeHtml(p.global_role)})</span></td>
                    <td><span class="badge badge-info">${escapeHtml(p.case_role)}</span></td>
                    <td>${p.revoked_at ? '<span class="badge badge-danger">Revoked</span>' : '<span class="badge badge-ok">Active</span>'}</td>
                    <td>${!p.revoked_at ? `<button class="btn btn-danger btn-sm revoke-perm-btn" data-uid="${escapeHtml(p.user_id)}" type="button">Revoke</button>` : '-'}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>

          <div>
            <h4>Additional Case Password Protection</h4>
            <p class="small muted">Adds a secondary Argon2id password gate on top of individual user RBAC.</p>
            <form id="case-pw-form">
              <div class="form-group">
                <label>Set / Change Case Password (leave blank to remove)</label>
                <input id="set-case-pw" type="password" placeholder="Min 6 chars, or blank to disable" />
              </div>
              <button class="btn btn-primary btn-sm" type="submit">Update Case Password Layer</button>
            </form>
          </div>
        </div>
      `;
      body.querySelector('#perm-form').onsubmit = async (e) => {
        e.preventDefault();
        try {
          await apiRequest(`/api/cases/${encodeURIComponent(c.case_id)}/permissions`, {
            method: 'POST',
            body: JSON.stringify({
              username: body.querySelector('#perm-user').value.trim(),
              case_role: body.querySelector('#perm-role').value,
            }),
          });
          toast('Case permission updated.', 'success');
          loadAndRender();
        } catch (err) { toast(err.message, 'error'); }
      };
      body.querySelectorAll('.revoke-perm-btn').forEach((b) => {
        b.onclick = async () => {
          try {
            await apiRequest(`/api/cases/${encodeURIComponent(c.case_id)}/permissions/${encodeURIComponent(b.dataset.uid)}`, {
              method: 'DELETE',
            });
            toast('Access revoked.', 'success');
            loadAndRender();
          } catch (err) { toast(err.message, 'error'); }
        };
      });
      body.querySelector('#case-pw-form').onsubmit = async (e) => {
        e.preventDefault();
        try {
          const val = body.querySelector('#set-case-pw').value;
          const res = await apiRequest(`/api/cases/${encodeURIComponent(c.case_id)}/password`, {
            method: 'POST',
            body: JSON.stringify({ new_case_password: val || null }),
          });
          toast(res.message, 'success');
          loadAndRender();
        } catch (err) { toast(err.message, 'error'); }
      };
    }
  }

  await loadAndRender();
}
