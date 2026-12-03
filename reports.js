// Report Center view: 10 report types, PDF/JSON/CSV generation, Report History, Version Comparison, Outdated alerts
import { apiRequest } from '../api.js';
import { state } from '../state.js';
import { beginnerGuideBanner, escapeHtml, formatDate, openModal, toast } from '../ui.js';

export async function renderReportsView(container) {
  if (!state.activeCaseId) {
    container.innerHTML = '<div class="card"><p class="muted">Select or create a case first to generate or download reports.</p></div>';
    return;
  }

  async function loadAndRender() {
    try {
      const [typesRes, repRes, caseRes] = await Promise.all([
        apiRequest('/api/reports/types'),
        apiRequest(`/api/cases/${encodeURIComponent(state.activeCaseId)}/reports`),
        apiRequest(`/api/cases/${encodeURIComponent(state.activeCaseId)}`),
      ]);
      renderBody(typesRes.report_types, repRes.reports, repRes.versions, caseRes);
    } catch (err) {
      if (err.status === 423) {
        container.innerHTML = `<div class="banner banner-warn">🔒 Case ${escapeHtml(state.activeCaseId)} is password-protected. Unlock it in Investigations first.</div>`;
      } else {
        container.innerHTML = `<div class="banner banner-danger">${escapeHtml(err.message)}</div>`;
      }
    }
  }

  function renderBody(reportTypes, reports, versions, caseRes) {
    const findings = caseRes.findings || [];
    const hasOutdated = versions.some((v) => v.is_outdated);

    container.innerHTML = `
      ${beginnerGuideBanner(
        state.uiMode,
        'Report Center & Version History',
        'Generate official PDF, JSON, or CSV reports from real saved database records. Previous reports are permanently archived so you can always re-download or compare versions.'
      )}

      ${hasOutdated ? `
        <div class="banner banner-warn">
          <strong>Update Notice:</strong> Newer evidence, information entries, or analysis results were saved after one or more earlier reports. Generate an updated report below to include the latest data.
        </div>
      ` : ''}

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Generate Forensic Report — <span class="mono">${escapeHtml(state.activeCaseId)}</span></h2>
            <p class="card-subtitle">Never overwrites earlier reports; every export is encrypted at rest and versioned</p>
          </div>
        </div>

        <form id="gen-report-form">
          <div class="form-row">
            <div class="form-group">
              <label>Report Type</label>
              <select id="rpt-type">
                ${reportTypes.map((t) => `<option>${escapeHtml(t)}</option>`).join('')}
              </select>
            </div>
            <div class="form-group">
              <label>Report Title</label>
              <input id="rpt-title" required value="${escapeHtml(caseRes.case.title)} — Investigation Report" />
            </div>
            <div class="form-group">
              <label>Export Format</label>
              <select id="rpt-fmt">
                <option value="pdf">PDF (Official Formatted Document)</option>
                <option value="json">JSON (Machine-Readable Full Data)</option>
                <option value="csv">CSV (Spreadsheet / Findings Table)</option>
              </select>
            </div>
            <div class="form-group">
              <label>Versioning Target</label>
              <select id="rpt-existing">
                <option value="">Create New Report Record (v1)</option>
                ${reports.map((r) => `<option value="${escapeHtml(r.report_id)}">New Version of ${escapeHtml(r.report_id)} (${escapeHtml(r.report_title.slice(0, 28))})</option>`).join('')}
              </select>
            </div>
          </div>

          <div class="form-group">
            <label>Findings Scope (Optional: check specific findings, or leave all unchecked to include entire latest case dataset)</label>
            <div style="max-height:140px;overflow-y:auto;background:var(--bg-navy);border:1px solid var(--border);border-radius:8px;padding:8px;">
              ${findings.length ? findings.map((f) => `
                <label style="display:flex;align-items:center;gap:8px;font-weight:400;margin:4px 0;cursor:pointer;">
                  <input type="checkbox" class="rpt-fnd-cb" value="${escapeHtml(f.finding_id)}" style="width:auto;" />
                  <span class="mono small">${escapeHtml(f.finding_id)}</span>
                  <span>[${escapeHtml(f.priority_band)}] ${escapeHtml(f.title)}</span>
                </label>
              `).join('') : '<span class="muted small">No findings yet; report will capture current case metadata and evidence inventory.</span>'}
            </div>
          </div>

          <button class="btn btn-primary" type="submit">Generate &amp; Save Report</button>
        </form>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Report History &amp; Downloads (${versions.length} saved versions)</h3>
            <p class="card-subtitle">Compare any two saved versions or download historical PDF/JSON/CSV exports</p>
          </div>
          ${versions.length >= 2 ? `
            <div class="flex">
              <select id="cmp-v1" style="width:auto;">${versions.map((v) => `<option value="${escapeHtml(v.report_version_id)}">${escapeHtml(v.report_id)} v${v.version_number} (${escapeHtml(v.file_format)})</option>`).join('')}</select>
              <span class="small muted">vs</span>
              <select id="cmp-v2" style="width:auto;">${versions.map((v, i) => `<option value="${escapeHtml(v.report_version_id)}" ${i === 1 ? 'selected' : ''}>${escapeHtml(v.report_id)} v${v.version_number} (${escapeHtml(v.file_format)})</option>`).join('')}</select>
              <button class="btn btn-sm" id="btn-cmp-reports" type="button">Compare Versions</button>
            </div>
          ` : ''}
        </div>

        ${versions.length ? `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Report ID / Ver</th><th>Title &amp; Type</th><th>Format</th><th>Analysis Ver</th><th>Generated By / Date</th><th>Status</th><th>Download</th></tr></thead>
              <tbody>
                ${versions.map((v) => `
                  <tr>
                    <td class="mono small">${escapeHtml(v.report_id)}<br/><strong>v${v.version_number}</strong> (${escapeHtml(v.report_version_id)})</td>
                    <td><strong>${escapeHtml(v.report_title)}</strong><br/><span class="small muted">${escapeHtml(v.report_type)}</span></td>
                    <td><span class="badge badge-info">${escapeHtml(v.file_format.toUpperCase())}</span></td>
                    <td class="mono small">v${v.included_analysis_version}</td>
                    <td class="small">${escapeHtml(v.generated_by_username)}<br/><span class="mono muted">${formatDate(v.generated_at)}</span></td>
                    <td>${v.is_outdated ? '<span class="badge badge-medium">Outdated (Newer Data)</span>' : '<span class="badge badge-ok">Current</span>'}</td>
                    <td><button class="btn btn-sm btn-primary dl-rpt-btn" data-ver="${escapeHtml(v.report_version_id)}" data-fmt="${escapeHtml(v.file_format)}" data-rid="${escapeHtml(v.report_id)}" data-vnum="${v.version_number}" type="button">Download</button></td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        ` : '<p class="muted small">No reports generated for this case yet.</p>'}
      </div>
    `;

    container.querySelector('#gen-report-form').onsubmit = async (e) => {
      e.preventDefault();
      const selected = [...container.querySelectorAll('.rpt-fnd-cb:checked')].map((cb) => cb.value);
      try {
        const res = await apiRequest(`/api/cases/${encodeURIComponent(state.activeCaseId)}/reports`, {
          method: 'POST',
          body: JSON.stringify({
            report_type: container.querySelector('#rpt-type').value,
            report_title: container.querySelector('#rpt-title').value.trim(),
            file_format: container.querySelector('#rpt-fmt').value,
            existing_report_id: container.querySelector('#rpt-existing').value || null,
            selected_finding_ids: selected.length ? selected : null,
          }),
        });
        toast(`Generated ${res.report.report_id} v${res.report.version_number} (${res.report.file_format.toUpperCase()})`, 'success');
        loadAndRender();
      } catch (err) {
        toast(err.message, 'error');
      }
    };

    container.querySelectorAll('.dl-rpt-btn').forEach((btn) => {
      btn.onclick = async () => {
        try {
          const res = await apiRequest(
            `/api/cases/${encodeURIComponent(state.activeCaseId)}/reports/versions/${encodeURIComponent(btn.dataset.ver)}/download`,
            { rawResponse: true }
          );
          const blob = await res.blob();
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = `${state.activeCaseId}_${btn.dataset.rid}_v${btn.dataset.vnum}.${btn.dataset.fmt}`;
          document.body.appendChild(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);
          toast('Report downloaded securely.', 'success');
        } catch (err) {
          toast(err.message, 'error');
        }
      };
    });

    const cmpBtn = container.querySelector('#btn-cmp-reports');
    if (cmpBtn) {
      cmpBtn.onclick = async () => {
        const v1 = container.querySelector('#cmp-v1').value;
        const v2 = container.querySelector('#cmp-v2').value;
        try {
          const res = await apiRequest(
            `/api/cases/${encodeURIComponent(state.activeCaseId)}/reports/compare?v1=${encodeURIComponent(v1)}&v2=${encodeURIComponent(v2)}`
          );
          const d = res.comparison;
          openModal(
            'Report Version Comparison',
            `
              <p class="small">Comparing <strong>${escapeHtml(d.base_version)}</strong> &rarr; <strong>${escapeHtml(d.target_version)}</strong></p>
              <ul class="small">
                <li>Evidence Count Delta: <strong>${d.evidence_count_delta >= 0 ? '+' : ''}${d.evidence_count_delta}</strong></li>
                <li>Findings Count Delta: <strong>${d.finding_count_delta >= 0 ? '+' : ''}${d.finding_count_delta}</strong></li>
                <li>Timeline Count Delta: <strong>${d.timeline_count_delta >= 0 ? '+' : ''}${d.timeline_count_delta}</strong></li>
                <li>Analysis Version: v${d.analysis_version_from} &rarr; v${d.analysis_version_to}</li>
              </ul>
              <h4 class="small">Added Findings</h4>
              <p class="mono small">${escapeHtml(d.added_finding_ids.join(', ') || 'None')}</p>
              <h4 class="small">Removed / Filtered Findings</h4>
              <p class="mono small">${escapeHtml(d.removed_finding_ids.join(', ') || 'None')}</p>
            `
          );
        } catch (err) { toast(err.message, 'error'); }
      };
    }
  }

  await loadAndRender();
}
