import React, { useCallback, useEffect, useState, useSyncExternalStore } from 'react';
import { createPortal } from 'react-dom';

const PLUGIN_ID = 'dsh-prompt-firewall';
const TAB_KIND = 'prompt-firewall';
export const inject = ['slots'];

function makeStore() {
  let open = false;
  const ls = new Set();
  return {
    getSnapshot: () => open,
    subscribe: (fn) => { ls.add(fn); return () => ls.delete(fn); },
    toggle: () => { open = !open; ls.forEach((fn) => fn()); },
    close: () => { open = false; ls.forEach((fn) => fn()); },
  };
}

function ShieldIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      <path d="M9 12l2 2 4-4" />
    </svg>
  );
}

function FirewallPanel({ onClose }) {
  const [data, setData] = useState(null);
  const [sample, setSample] = useState('');
  const [scanRes, setScanRes] = useState(null);
  const [tab, setTab] = useState('scanner');
  const [notice, setNotice] = useState('');

  const load = useCallback(async () => {
    try {
      const r = await fetch('/firewall-api/status');
      setData(await r.json());
    } catch (e) {
      setNotice(`Status error: ${e.message}`);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  const updatePolicy = async (patch) => {
    try {
      const r = await fetch('/firewall-api/policy', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      const res = await r.json();
      if (res.ok) {
        setNotice(`Policy updated (${res.policy.mode})`);
        await load();
      }
    } catch (e) {
      setNotice(`Update failed: ${e.message}`);
    }
  };

  const toggleRule = (ruleId, currentlyEnabled) => {
    const disabled = new Set(data?.policy?.disabledRules ?? []);
    if (currentlyEnabled) disabled.add(ruleId);
    else disabled.delete(ruleId);
    updatePolicy({ disabledRules: [...disabled] });
  };

  const runScan = async (e) => {
    e.preventDefault();
    if (!sample.trim()) return;
    const r = await fetch('/firewall-api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: sample, source: 'sidebar-scanner' }),
    });
    const res = await r.json();
    setScanRes(res);
    load();
  };

  const clearAudit = async () => {
    await fetch('/firewall-api/audit', { method: 'DELETE' });
    setNotice('Audit log cleared');
    load();
  };

  const policy = data?.policy ?? { mode: 'balanced', injectPromptGuard: true, disabledRules: [] };
  const rules = data?.rules ?? [];
  const events = data?.recentEvents ?? [];

  return (
    <div className="pfw-panel">
      <div className="pfw-head">
        <strong>Prompt Firewall</strong>
        <div className="pfw-row">
          <select aria-label="Firewall Mode" value={policy.mode} onChange={(e) => updatePolicy({ mode: e.target.value })}>
            <option value="strict">Strict</option>
            <option value="balanced">Balanced</option>
            <option value="audit">Audit Only</option>
          </select>
          {onClose && <button type="button" onClick={onClose}>×</button>}
        </div>
      </div>

      <label className="pfw-check">
        <input type="checkbox" checked={policy.injectPromptGuard} onChange={(e) => updatePolicy({ injectPromptGuard: e.target.checked })} />
        <span>Inject anti-XPIA system guard block</span>
      </label>

      <div className="pfw-tabs">
        <button type="button" aria-pressed={tab === 'scanner'} onClick={() => setTab('scanner')}>Scanner</button>
        <button type="button" aria-pressed={tab === 'rules'} onClick={() => setTab('rules')}>Rules ({rules.filter((r) => r.enabled).length}/{rules.length})</button>
        <button type="button" aria-pressed={tab === 'audit'} onClick={() => setTab('audit')}>Audit ({events.length})</button>
      </div>

      {tab === 'scanner' && (
        <form className="pfw-scan" onSubmit={runScan}>
          <textarea rows={4} value={sample} onChange={(e) => setSample(e.target.value)} placeholder="Paste untrusted text, shell command, or snippet to scan for XPIA, privilege escalation, or API key leaks..." />
          <button type="submit" className="pfw-primary">Scan Now</button>
          {scanRes && (
            <div className={`pfw-result ${scanRes.findings?.length ? 'bad' : 'ok'}`}>
              <strong>{scanRes.findings?.length ? (scanRes.blocked ? 'BLOCKED' : 'AUDIT ALERT') : 'CLEAN'} ({scanRes.latencyUs}µs)</strong>
              {(scanRes.findings || []).map((f) => (
                <div key={f.id} className="pfw-finding">[{f.severity}] {f.id}: {f.description}</div>
              ))}
            </div>
          )}
        </form>
      )}

      {tab === 'rules' && (
        <div className="pfw-list">
          {rules.map((r) => (
            <label key={r.id} className="pfw-rule">
              <input type="checkbox" checked={r.enabled} onChange={() => toggleRule(r.id, r.enabled)} />
              <div><strong>{r.id}</strong> <small>({r.category} · {r.severity})</small><div>{r.description}</div></div>
            </label>
          ))}
        </div>
      )}

      {tab === 'audit' && (
        <div className="pfw-list">
          <div className="pfw-row" style={{ justifyContent: 'space-between', marginBottom: 8 }}>
            <small>Secrets are automatically redacted before logging.</small>
            <button type="button" onClick={clearAudit}>Clear</button>
          </div>
          {!events.length && <p className="pfw-muted">No alerts recorded yet.</p>}
          {events.map((ev, i) => (
            <div key={i} className="pfw-event">
              <div><strong>{ev.blocked ? 'BLOCKED' : 'AUDIT'}</strong> · {ev.rules?.join(', ')}</div>
              <small>{ev.ts} ({ev.source})</small>
              <code>{ev.sample}</code>
            </div>
          ))}
        </div>
      )}
      {notice && <div className="pfw-notice">{notice}</div>}
    </div>
  );
}

function ModalHost({ store }) {
  const open = useSyncExternalStore(store.subscribe, store.getSnapshot, store.getSnapshot);
  if (!open) return null;
  return createPortal(
    <div className="pfw-mask" onPointerDown={(e) => { if (e.target === e.currentTarget) store.close(); }}>
      <div className="pfw-modal"><FirewallPanel onClose={store.close} /></div>
    </div>,
    document.body,
  );
}

function ToolbarBtn({ onOpen }) {
  return (
    <button type="button" className="pfw-tbtn" title="Prompt Firewall" aria-label="Prompt Firewall" onClick={onOpen}>
      <ShieldIcon />
    </button>
  );
}

export function apply(ctx) {
  const store = makeStore();
  ctx.effect(() => {
    const style = document.createElement('style');
    style.dataset.plugin = PLUGIN_ID;
    style.textContent = __PFW_CSS__;
    document.head.appendChild(style);
    return () => style.remove();
  }, 'prompt-firewall: styles');

  ctx.effect(() => {
    const tabs = ctx.get('sidebarRightTabs');
    if (!tabs || typeof tabs.register !== 'function') return () => {};
    return tabs.register({
      id: PLUGIN_ID,
      kind: TAB_KIND,
      priority: 'extension',
      title: () => 'Firewall',
      guide: [{ id: 'prompt-firewall', order: 14, title: () => 'Prompt Firewall', description: () => 'Real-time XPIA, privilege escalation & secret leak scanner', icon: ShieldIcon }],
    });
  }, 'prompt-firewall: right tab');

  ctx.effect(() => ctx.slots.inject('sidebar.right.pane.tab', () => ctx.slots.register(
    { name: 'sidebar.right.pane.tab', key: PLUGIN_ID },
    () => <FirewallPanel />,
  )), 'prompt-firewall: tab body');

  ctx.effect(() => ctx.slots.inject('shell.overlay', () => ctx.slots.register(
    { name: 'shell.overlay', id: 'prompt-firewall-modal', order: 36, inject: () => ({ store }) },
    ModalHost,
  )), 'prompt-firewall: modal');

  ctx.effect(() => ctx.slots.inject('conversation.input.right', () => ctx.slots.register(
    { name: 'conversation.input.right', id: 'prompt-firewall-trigger', order: 87, inject: () => ({ onOpen: store.toggle }) },
    ToolbarBtn,
  )), 'prompt-firewall: trigger');
}
