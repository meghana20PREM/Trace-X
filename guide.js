// Global AI Assistant Guide Drawer: stateful next-step ideas + how-to-use Q&A
import { apiRequest } from './api.js';
import { state } from './state.js';
import { escapeHtml, toast } from './ui.js';

let drawerOpen = false;
let guideMessages = [];

export function isGuideOpen() {
  return drawerOpen;
}

export function toggleGuideDrawer(helpers, forceOpen = null) {
  drawerOpen = forceOpen !== null ? forceOpen : !drawerOpen;
  renderGuideDrawer(helpers);
}

export async function renderGuideDrawer(helpers) {
  let host = document.getElementById('ai-guide-host');
  if (!host) {
    host = document.createElement('div');
    host.id = 'ai-guide-host';
    document.body.appendChild(host);
  }
  if (!state.user || !drawerOpen) {
    host.innerHTML = '';
    return;
  }

  host.innerHTML = `
    <aside class="guide-drawer" aria-label="AI Investigation Assistant Guide">
      <div class="guide-header">
        <div>
          <strong>💡 TRACE-X AI Guide</strong>
          <div class="small muted">Ideas, next steps &amp; how-to help</div>
        </div>
        <button class="btn btn-sm" id="guide-close-btn" type="button">Close</button>
      </div>
      <div class="guide-body" id="guide-body">
        <p class="muted small">Analyzing current case state...</p>
      </div>
    </aside>
  `;
  host.querySelector('#guide-close-btn').onclick = () => {
    drawerOpen = false;
    host.innerHTML = '';
  };

  try {
    const params = new URLSearchParams({ current_view: state.currentNav });
    if (state.activeCaseId) params.set('case_id', state.activeCaseId);
    const nextData = await apiRequest(`/api/ai/next-steps?${params.toString()}`);
    const body = host.querySelector('#guide-body');
    if (!body) return;

    body.innerHTML = `
      <div class="banner banner-info" style="margin-bottom:12px;">
        <strong>Current Status:</strong> ${escapeHtml(nextData.headline)}
        <div class="small muted" style="margin-top:4px;">${escapeHtml(nextData.view_tip)}</div>
      </div>

      <h4 style="margin:0 0 8px;font-size:13px;">Recommended Next Steps</h4>
      <div style="display:flex;flex-direction:column;gap:8px;margin-bottom:14px;">
        ${nextData.suggestions.map((s) => `
          <div class="guide-step-card">
            <div class="between">
              <strong class="small">${escapeHtml(s.title)}</strong>
              <span class="badge ${s.priority === 'high' ? 'badge-high' : s.priority === 'medium' ? 'badge-medium' : 'badge-info'}">${escapeHtml(s.priority)}</span>
            </div>
            <div class="small muted" style="margin:4px 0 8px;">${escapeHtml(s.reason)}</div>
            <button class="btn btn-sm btn-primary guide-nav-btn" data-nav="${escapeHtml(s.target_nav)}" type="button">${escapeHtml(s.action_label)}</button>
          </div>
        `).join('')}
      </div>

      <h4 style="margin:0 0 6px;font-size:13px;">Quick Ideas &amp; Questions</h4>
      <div class="flex" style="margin-bottom:10px;">
        <button class="btn btn-sm guide-quick-q" data-q="What should I do next?" type="button">What next?</button>
        <button class="btn btn-sm guide-quick-q" data-q="If I upload evidence now, what will it find?" type="button">What will upload find?</button>
        <button class="btn btn-sm guide-quick-q" data-q="How does scoring work?" type="button">How scoring works</button>
      </div>

      <div class="chat-box" id="guide-chat-box" style="max-height:220px;">
        ${guideMessages.length ? guideMessages.map((m) => `
          <div class="chat-msg ${m.role}">
            <div class="small muted" style="margin-bottom:2px;"><strong>${escapeHtml(m.module || m.role)}</strong></div>
            <div>${escapeHtml(m.content)}</div>
          </div>
        `).join('') : '<p class="muted small">Ask me anything about how to use TRACE-X or what to do next in your investigation.</p>'}
      </div>

      <form id="guide-ask-form" class="flex" style="flex-wrap:nowrap;">
        <input id="guide-q-input" placeholder="Ask what to do next..." required />
        <button class="btn btn-primary btn-sm" type="submit">Ask</button>
      </form>
    `;

    body.querySelectorAll('.guide-nav-btn').forEach((b) => {
      b.onclick = () => {
        helpers.navigate(b.dataset.nav);
      };
    });

    async function sendGuideQuestion(q) {
      guideMessages.push({ role: 'user', module: 'You', content: q });
      try {
        const reply = await apiRequest('/api/ai/guide', {
          method: 'POST',
          body: JSON.stringify({
            question: q,
            case_id: state.activeCaseId || null,
            current_view: state.currentNav,
          }),
        });
        guideMessages.push({
          role: 'assistant',
          module: reply.specialist_module || 'AI Guide',
          content: reply.content,
        });
        renderGuideDrawer(helpers);
      } catch (err) {
        toast(err.message, 'error');
      }
    }

    body.querySelectorAll('.guide-quick-q').forEach((b) => {
      b.onclick = () => sendGuideQuestion(b.dataset.q);
    });

    body.querySelector('#guide-ask-form').onsubmit = (e) => {
      e.preventDefault();
      const inp = body.querySelector('#guide-q-input');
      const q = inp.value.trim();
      if (!q) return;
      sendGuideQuestion(q);
    };
  } catch (err) {
    toast(err.message, 'error');
  }
}
