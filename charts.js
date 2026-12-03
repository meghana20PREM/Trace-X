// Lightweight zero-dependency SVG charts for TRACE-X
import { escapeHtml } from './ui.js';

export function renderPriorityBarChart(high, medium, low) {
  const max = Math.max(1, high, medium, low);
  const bars = [
    { label: 'High (70-100)', count: high, color: '#ef4444' },
    { label: 'Medium (40-69)', count: medium, color: '#f59e0b' },
    { label: 'Low (0-39)', count: low, color: '#3b82f6' },
  ];
  return `
    <div style="display:flex;flex-direction:column;gap:10px;">
      ${bars.map((b) => {
        const pct = Math.round((b.count / max) * 100);
        return `
          <div>
            <div class="between small" style="margin-bottom:4px;">
              <span>${escapeHtml(b.label)}</span>
              <strong>${b.count}</strong>
            </div>
            <div class="progress-track" style="height:12px;">
              <div style="width:${pct}%;height:100%;background:${b.color};border-radius:999px;"></div>
            </div>
          </div>
        `;
      }).join('')}
    </div>
  `;
}

export function renderCategoryDistributionSvg(items) {
  const counts = {};
  for (const it of items) {
    const k = it.label;
    counts[k] = (counts[k] || 0) + it.value;
  }
  const entries = Object.entries(counts);
  if (!entries.length) {
    return '<p class="muted small">No data points available yet.</p>';
  }
  const total = entries.reduce((acc, [, v]) => acc + v, 0) || 1;
  const palette = ['#3b82f6', '#ef4444', '#f59e0b', '#10b981', '#a855f7', '#38bdf8'];
  let offset = 0;
  const segments = entries.map(([label, val], idx) => {
    const pct = (val / total) * 100;
    const dash = `${pct} ${100 - pct}`;
    const seg = `<circle r="15.9155" cx="21" cy="21" fill="transparent" stroke="${palette[idx % palette.length]}" stroke-width="6" stroke-dasharray="${dash}" stroke-dashoffset="${-offset}" />`;
    offset += pct;
    return { seg, label, val, color: palette[idx % palette.length] };
  });

  return `
    <div class="flex" style="gap:18px;align-items:center;">
      <svg width="110" height="110" viewBox="0 0 42 42" aria-label="Distribution chart">
        <circle r="15.9155" cx="21" cy="21" fill="transparent" stroke="#1e293b" stroke-width="6"></circle>
        ${segments.map((s) => s.seg).join('')}
      </svg>
      <div style="display:flex;flex-direction:column;gap:5px;">
        ${segments.map((s) => `
          <div class="flex small">
            <span style="width:10px;height:10px;border-radius:2px;background:${s.color};display:inline-block;"></span>
            <span>${escapeHtml(s.label)}: <strong>${s.val}</strong></span>
          </div>
        `).join('')}
      </div>
    </div>
  `;
}
