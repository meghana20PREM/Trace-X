// Shared UI helpers with strict XSS escaping

export function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatDate(iso) {
  if (!iso) return 'N/A';
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return escapeHtml(iso);
    return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  } catch (_) {
    return escapeHtml(iso);
  }
}

export function toast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  if (!container) return;
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, 4200);
}

export function openModal(title, bodyHtml) {
  const root = document.getElementById('modal-root');
  if (!root) return;
  root.innerHTML = `
    <div class="modal-backdrop" id="modal-backdrop">
      <div class="modal-panel" role="dialog" aria-modal="true">
        <div class="between" style="margin-bottom:14px;">
          <h3 class="card-title">${escapeHtml(title)}</h3>
          <button class="btn btn-sm" id="modal-close-btn" type="button">Close</button>
        </div>
        <div id="modal-body">${bodyHtml}</div>
      </div>
    </div>
  `;
  document.getElementById('modal-close-btn').onclick = closeModal;
  document.getElementById('modal-backdrop').onclick = (e) => {
    if (e.target.id === 'modal-backdrop') closeModal();
  };
}

export function closeModal() {
  const root = document.getElementById('modal-root');
  if (root) root.innerHTML = '';
}

export function badgePriority(band) {
  const b = (band || 'Low').toLowerCase();
  const cls = b === 'critical' ? 'badge-critical' : b === 'high' ? 'badge-high' : b === 'medium' ? 'badge-medium' : 'badge-low';
  return `<span class="badge ${cls}">${escapeHtml(band || 'Low')}</span>`;
}

export function badgeCategory(cat) {
  const map = {
    'Observed Fact': 'badge-ok',
    'Deterministic Alert': 'badge-high',
    'AI Interpretation': 'badge-purple',
    'Hypothesis': 'badge-medium',
    'Recommendation': 'badge-low',
  };
  const cls = map[cat] || 'badge-neutral';
  return `<span class="badge ${cls}">${escapeHtml(cat)}</span>`;
}

export function badgeReview(status) {
  const map = {
    'Confirmed': 'badge-ok',
    'Needs Review': 'badge-medium',
    'Dismissed': 'badge-neutral',
    'False Positive': 'badge-info',
  };
  return `<span class="badge ${map[status] || 'badge-neutral'}">${escapeHtml(status)}</span>`;
}

export function tip(text) {
  return `<span class="tooltip-hint" title="${escapeHtml(text)}">?</span>`;
}

export function beginnerGuideBanner(uiMode, title, explanation) {
  if (uiMode !== 'beginner') return '';
  return `<div class="banner banner-info"><strong>Beginner Guide — ${escapeHtml(title)}:</strong> ${escapeHtml(explanation)}</div>`;
}
