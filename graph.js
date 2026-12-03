// Interactive SVG Relationship Graph for TRACE-X (evidence-grounded edges only)
import { escapeHtml } from './ui.js';

const TYPE_COLORS = {
  Evidence: '#3b82f6',
  Process: '#a855f7',
  Account: '#10b981',
  IP: '#ef4444',
  Domain: '#f59e0b',
  File: '#38bdf8',
  Finding: '#f43f5e',
};

export function mountRelationshipGraph(containerEl, detailEl, nodes, edges) {
  if (!nodes.length) {
    containerEl.innerHTML = '<p class="muted" style="padding:18px;">No evidence-backed relationships yet. Run Start AI Investigation after uploading evidence.</p>';
    return;
  }

  const width = 880;
  const height = 460;
  // Deterministic circular/layered layout grouped by node type so layout is clean and legible
  const typesOrder = ['Evidence', 'Account', 'Process', 'File', 'IP', 'Domain', 'Finding'];
  const grouped = new Map();
  for (const n of nodes) {
    const t = n.type || 'Other';
    if (!grouped.has(t)) grouped.set(t, []);
    grouped.get(t).push(n);
  }
  const activeTypes = typesOrder.filter((t) => grouped.has(t));
  for (const t of grouped.keys()) {
    if (!activeTypes.includes(t)) activeTypes.push(t);
  }

  const pos = new Map();
  const colCount = Math.max(1, activeTypes.length);
  activeTypes.forEach((t, colIdx) => {
    const colNodes = grouped.get(t);
    const x = 90 + (colCount === 1 ? width / 2 - 90 : (colIdx * (width - 180)) / (colCount - 1));
    colNodes.forEach((n, rowIdx) => {
      const y = 60 + ((rowIdx + 1) * (height - 90)) / (colNodes.length + 1);
      pos.set(n.id, { x, y });
    });
  });

  let zoom = 1;
  let panX = 0;
  let panY = 0;

  function renderSvg() {
    const vbW = width / zoom;
    const vbH = height / zoom;
    const edgeSvg = edges.map((e, idx) => {
      const p1 = pos.get(e.source_node_id);
      const p2 = pos.get(e.target_node_id);
      if (!p1 || !p2) return '';
      const mx = (p1.x + p2.x) / 2;
      const my = (p1.y + p2.y) / 2;
      return `
        <g class="graph-edge" data-edge-idx="${idx}" style="cursor:pointer;">
          <line x1="${p1.x}" y1="${p1.y}" x2="${p2.x}" y2="${p2.y}" stroke="#475569" stroke-width="1.6" stroke-opacity="0.8" />
          <circle cx="${mx}" cy="${my}" r="4" fill="#64748b" />
        </g>
      `;
    }).join('');

    const nodeSvg = nodes.map((n, idx) => {
      const p = pos.get(n.id);
      const color = TYPE_COLORS[n.type] || '#94a3b8';
      const shortLabel = n.label.length > 22 ? n.label.slice(0, 20) + '...' : n.label;
      return `
        <g class="graph-node" data-node-idx="${idx}" style="cursor:pointer;">
          <circle cx="${p.x}" cy="${p.y}" r="14" fill="${color}" fill-opacity="0.22" stroke="${color}" stroke-width="2" />
          <text x="${p.x}" y="${p.y - 19}" text-anchor="middle" fill="#94a3b8" font-size="9.5" font-weight="600">${escapeHtml(n.type)}</text>
          <text x="${p.x}" y="${p.y + 27}" text-anchor="middle" fill="#e2e8f0" font-size="10.5">${escapeHtml(shortLabel)}</text>
        </g>
      `;
    }).join('');

    containerEl.innerHTML = `
      <div class="between" style="padding:8px 12px;border-bottom:1px solid var(--border);background:var(--bg-card);">
        <div class="flex small">
          ${Object.entries(TYPE_COLORS).map(([t, c]) => `<span class="flex"><span style="width:9px;height:9px;border-radius:50%;background:${c};display:inline-block;"></span>${escapeHtml(t)}</span>`).join('')}
        </div>
        <div class="flex">
          <button class="btn btn-sm" id="g-zoom-in" type="button">+</button>
          <button class="btn btn-sm" id="g-zoom-out" type="button">-</button>
          <button class="btn btn-sm" id="g-reset" type="button">Reset</button>
        </div>
      </div>
      <svg width="100%" height="440" viewBox="${panX} ${panY} ${vbW} ${vbH}" style="display:block;background:#070d19;">
        ${edgeSvg}
        ${nodeSvg}
      </svg>
    `;

    containerEl.querySelector('#g-zoom-in').onclick = () => { zoom = Math.min(2.5, zoom + 0.25); renderSvg(); };
    containerEl.querySelector('#g-zoom-out').onclick = () => { zoom = Math.max(0.6, zoom - 0.25); renderSvg(); };
    containerEl.querySelector('#g-reset').onclick = () => { zoom = 1; panX = 0; panY = 0; renderSvg(); };

    containerEl.querySelectorAll('.graph-node').forEach((el) => {
      el.onclick = () => {
        const n = nodes[Number(el.dataset.nodeIdx)];
        const linked = edges.filter((e) => e.source_node_id === n.id || e.target_node_id === n.id);
        detailEl.innerHTML = `
          <div class="banner banner-info">
            <strong>Node Selected:</strong> [${escapeHtml(n.type)}] <span class="mono">${escapeHtml(n.label)}</span>
            <ul style="margin:8px 0 0 18px;">
              ${linked.map((e) => `
                <li>
                  <strong>${escapeHtml(e.relation_type)}</strong> (${escapeHtml(e.source_label)} &rarr; ${escapeHtml(e.target_label)}):
                  ${escapeHtml(e.rationale)} <span class="mono muted">[${escapeHtml(e.supporting_evidence_id || '')}]</span>
                </li>
              `).join('')}
            </ul>
          </div>
        `;
      };
    });

    containerEl.querySelectorAll('.graph-edge').forEach((el) => {
      el.onclick = () => {
        const e = edges[Number(el.dataset.edgeIdx)];
        detailEl.innerHTML = `
          <div class="banner banner-info">
            <strong>Relationship Provenance:</strong> ${escapeHtml(e.source_label)} <em>${escapeHtml(e.relation_type)}</em> ${escapeHtml(e.target_label)}<br/>
            <span>Why this link exists: ${escapeHtml(e.rationale)}</span><br/>
            <span class="mono small muted">Supporting Evidence: ${escapeHtml(e.supporting_evidence_id || 'N/A')} | Artifact: ${escapeHtml(e.supporting_artifact_id || 'N/A')}</span>
          </div>
        `;
      };
    });
  }

  renderSvg();
}
