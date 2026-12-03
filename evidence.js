// Evidence Center view: Upload, SHA-256 verification, read-only vault preservation, chain of custody, extracted artifacts
import { apiRequest } from '../api.js';
import { state } from '../state.js';
import { beginnerGuideBanner, escapeHtml, formatDate, openModal, toast } from '../ui.js';

export async function renderEvidenceView(container, helpers) {
  if (!state.activeCaseId) {
    container.innerHTML = '<div class="card"><p class="muted">Select or create a case first to manage forensic evidence.</p></div>';
    return;
  }

  async function loadAndRender() {
    try {
      const [evRes, fmtRes] = await Promise.all([
        apiRequest(`/api/cases/${encodeURIComponent(state.activeCaseId)}/evidence`),
        apiRequest('/api/evidence/supported-formats'),
      ]);
      renderBody(evRes.evidence, evRes.chain_of_custody, fmtRes);
    } catch (err) {
      if (err.status === 423) {
        container.innerHTML = `<div class="banner banner-warn">🔒 Case ${escapeHtml(state.activeCaseId)} is password-protected. Unlock it in Investigations first.</div>`;
      } else {
        container.innerHTML = `<div class="banner banner-danger">${escapeHtml(err.message)}</div>`;
      }
    }
  }

  function renderBody(items, custody, fmtRes) {
    container.innerHTML = `
      ${beginnerGuideBanner(
        state.uiMode,
        'Forensic Evidence Vault',
        'Original uploaded files are hashed (SHA-256), encrypted at rest, and locked read-only so they are never modified. Always verify hashes to prove integrity.'
      )}

      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Upload Authorized Forensic Evidence — <span class="mono">${escapeHtml(state.activeCaseId)}</span></h3>
            <p class="card-subtitle">Supported: ${escapeHtml(fmtRes.supported_extensions.join(', '))}</p>
          </div>
          <button class="btn btn-primary" id="ev-go-ai" type="button">🚀 Run AI Investigation</button>
        </div>

        <form id="ev-upload-form" class="form-row">
          <div><label>Select Evidence File *</label><input id="ev-file" type="file" required /></div>
          <div><label>Evidence Source</label><input id="ev-source" value="Authorized Endpoint Export" /></div>
          <div><label>Notes</label><input id="ev-notes" placeholder="Collector / acquisition context" /></div>
          <div style="display:flex;align-items:flex-end;"><button class="btn btn-primary" style="width:100%;" type="submit">Upload &amp; Compute SHA-256</button></div>
        </form>
        <p class="small muted" style="margin:8px 0 0;">${escapeHtml(fmtRes.notes)}</p>
      </div>

      <div class="card">
        <h3 class="card-title">Evidence Inventory (${items.length})</h3>
        ${items.length ? `
          <div class="table-wrap" style="margin-top:10px;">
            <table>
              <thead><tr><th>Evidence ID</th><th>Filename &amp; Format</th><th>SHA-256 Hash</th><th>Integrity</th><th>Analysis</th><th>Uploaded</th><th>Actions</th></tr></thead>
              <tbody>
                ${items.map((ev) => `
                  <tr>
                    <td class="mono small">${escapeHtml(ev.evidence_id)}</td>
                    <td>
                      <strong>${escapeHtml(ev.original_filename)}</strong>
                      <div class="small muted">${ev.file_size.toLocaleString()} bytes • ${escapeHtml(ev.detected_format)} • ${escapeHtml(ev.source)}</div>
                      ${state.uiMode === 'advanced' ? `<div class="mono small muted">Parser: ${escapeHtml(ev.parser_version)} | Encrypted Vault: ${ev.is_encrypted ? 'AES-256-GCM' : 'No'}</div>` : ''}
                    </td>
                    <td class="mono small" title="${escapeHtml(ev.sha256_hash)}">${state.uiMode === 'advanced' ? escapeHtml(ev.sha256_hash) : escapeHtml(ev.sha256_hash.slice(0, 18) + '...')}</td>
                    <td><span class="badge ${ev.integrity_status === 'verified' ? 'badge-ok' : 'badge-high'}">${escapeHtml(ev.integrity_status)}</span></td>
                    <td><span class="badge ${ev.analysis_status === 'parsed' ? 'badge-info' : ev.analysis_status === 'corrupt_input' ? 'badge-high' : 'badge-neutral'}">${escapeHtml(ev.analysis_status)}</span></td>
                    <td class="small">${escapeHtml(ev.uploaded_by_username)}<br/><span class="mono muted">${formatDate(ev.uploaded_at)}</span></td>
                    <td class="flex">
                      <button class="btn btn-sm verify-ev-btn" data-id="${escapeHtml(ev.evidence_id)}" type="button">Verify SHA-256</button>
                      <button class="btn btn-sm preview-ev-btn" data-id="${escapeHtml(ev.evidence_id)}" type="button">Preview</button>
                      <button class="btn btn-sm arts-ev-btn" data-id="${escapeHtml(ev.evidence_id)}" type="button">Artifacts</button>
                    </td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        ` : '<p class="muted small" style="margin-top:10px;">No evidence uploaded yet for this case.</p>'}
      </div>

      <div class="card">
        <h3 class="card-title">Chain-of-Custody &amp; Hash Verification Log (${custody.length})</h3>
        ${custody.length ? `
          <div class="table-wrap" style="margin-top:10px;">
            <table>
              <thead><tr><th>Time</th><th>Evidence ID</th><th>Type</th><th>SHA-256</th><th>Result</th><th>Verified By</th><th>Details</th></tr></thead>
              <tbody>
                ${custody.map((h) => `
                  <tr>
                    <td class="mono small">${formatDate(h.verified_at)}</td>
                    <td class="mono small">${escapeHtml(h.evidence_id)}</td>
                    <td>${escapeHtml(h.verification_type)}</td>
                    <td class="mono small">${escapeHtml(h.sha256_hash.slice(0, 20))}...</td>
                    <td>${h.verified_ok ? '<span class="badge badge-ok">Verified Match</span>' : '<span class="badge badge-high">Mismatch</span>'}</td>
                    <td>${escapeHtml(h.verified_by_username)}</td>
                    <td class="small muted">${escapeHtml(h.details)}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        ` : '<p class="muted small" style="margin-top:10px;">No verification records yet.</p>'}
      </div>
    `;

    container.querySelector('#ev-go-ai').onclick = () => helpers.navigate('ai');

    container.querySelector('#ev-upload-form').onsubmit = async (e) => {
      e.preventDefault();
      const fileEl = container.querySelector('#ev-file');
      if (!fileEl.files || !fileEl.files[0]) return;
      const fd = new FormData();
      fd.append('file', fileEl.files[0]);
      fd.append('source', container.querySelector('#ev-source').value.trim());
      fd.append('notes', container.querySelector('#ev-notes').value.trim());
      try {
        const res = await apiRequest(`/api/cases/${encodeURIComponent(state.activeCaseId)}/evidence`, {
          method: 'POST',
          body: fd,
        });
        toast(`Uploaded ${res.evidence.evidence_id} (SHA-256 verified & encrypted at rest)`, 'success');
        loadAndRender();
      } catch (err) {
        toast(err.message, 'error');
      }
    };

    container.querySelectorAll('.verify-ev-btn').forEach((btn) => {
      btn.onclick = async () => {
        try {
          const res = await apiRequest(
            `/api/cases/${encodeURIComponent(state.activeCaseId)}/evidence/${encodeURIComponent(btn.dataset.id)}/verify`,
            { method: 'POST' }
          );
          toast(
            res.verified_ok
              ? `SHA-256 match confirmed for ${res.evidence_id}`
              : `HASH MISMATCH for ${res.evidence_id}!`,
            res.verified_ok ? 'success' : 'error'
          );
          loadAndRender();
        } catch (err) { toast(err.message, 'error'); }
      };
    });

    container.querySelectorAll('.preview-ev-btn').forEach((btn) => {
      btn.onclick = async () => {
        try {
          const res = await apiRequest(
            `/api/cases/${encodeURIComponent(state.activeCaseId)}/evidence/${encodeURIComponent(btn.dataset.id)}/preview`
          );
          openModal(
            `Read-Only Evidence Preview (${res.evidence_id})`,
            `<div class="banner banner-info small">Read-only decrypted view (${escapeHtml(res.preview_mode)}). Original vault file remains untouched.</div>
             <pre class="mono" style="white-space:pre-wrap;background:var(--bg-navy);padding:12px;border-radius:8px;max-height:420px;overflow:auto;">${escapeHtml(res.preview_text)}</pre>`
          );
        } catch (err) { toast(err.message, 'error'); }
      };
    });

    container.querySelectorAll('.arts-ev-btn').forEach((btn) => {
      btn.onclick = async () => {
        try {
          const res = await apiRequest(
            `/api/cases/${encodeURIComponent(state.activeCaseId)}/evidence/${encodeURIComponent(btn.dataset.id)}/artifacts`
          );
          openModal(
            `Extracted Artifacts (${btn.dataset.id}) — ${res.artifacts.length}`,
            res.artifacts.length
              ? res.artifacts.slice(0, 60).map((a) => `
                  <div style="border-bottom:1px solid var(--border);padding:8px 0;">
                    <div class="between small">
                      <span class="mono"><strong>${escapeHtml(a.artifact_id)}</strong> • ${escapeHtml(a.artifact_type)}</span>
                      <span class="mono muted">${escapeHtml(a.timestamp || 'No timestamp')} (${escapeHtml(a.timezone_info)})</span>
                    </div>
                    <div class="small" style="margin-top:3px;">${escapeHtml(a.summary)}</div>
                    <div class="mono small muted">${escapeHtml(a.source_location)}</div>
                  </div>
                `).join('')
              : '<p class="muted">No extracted artifacts yet. Run Start AI Investigation to parse this evidence.</p>'
          );
        } catch (err) { toast(err.message, 'error'); }
      };
    });
  }

  await loadAndRender();
}
