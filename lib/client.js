window.__ModuleLoader__.load({id:"dsh-prompt-firewall",factory:(require)=>{var module={exports:{}};var exports=module.exports;
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/client.jsx
var client_exports = {};
__export(client_exports, {
  apply: () => apply,
  inject: () => inject
});
module.exports = __toCommonJS(client_exports);
var import_react = __toESM(require("react"), 1);
var import_react_dom = require("react-dom");
var import_jsx_runtime = require("react/jsx-runtime");
var PLUGIN_ID = "dsh-prompt-firewall";
var TAB_KIND = "prompt-firewall";
var inject = ["slots"];
function makeStore() {
  let open = false;
  const ls = /* @__PURE__ */ new Set();
  return {
    getSnapshot: () => open,
    subscribe: (fn) => {
      ls.add(fn);
      return () => ls.delete(fn);
    },
    toggle: () => {
      open = !open;
      ls.forEach((fn) => fn());
    },
    close: () => {
      open = false;
      ls.forEach((fn) => fn());
    }
  };
}
function ShieldIcon() {
  return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("svg", { width: "16", height: "16", viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: "1.9", strokeLinecap: "round", strokeLinejoin: "round", "aria-hidden": "true", children: [
    /* @__PURE__ */ (0, import_jsx_runtime.jsx)("path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" }),
    /* @__PURE__ */ (0, import_jsx_runtime.jsx)("path", { d: "M9 12l2 2 4-4" })
  ] });
}
function FirewallPanel({ onClose }) {
  const [data, setData] = (0, import_react.useState)(null);
  const [sample, setSample] = (0, import_react.useState)("");
  const [scanRes, setScanRes] = (0, import_react.useState)(null);
  const [tab, setTab] = (0, import_react.useState)("scanner");
  const [notice, setNotice] = (0, import_react.useState)("");
  const load = (0, import_react.useCallback)(async () => {
    try {
      const r = await fetch("/firewall-api/status");
      setData(await r.json());
    } catch (e) {
      setNotice(`Status error: ${e.message}`);
    }
  }, []);
  (0, import_react.useEffect)(() => {
    load();
  }, [load]);
  const updatePolicy = async (patch) => {
    try {
      const r = await fetch("/firewall-api/policy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch)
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
    const r = await fetch("/firewall-api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: sample, source: "sidebar-scanner" })
    });
    const res = await r.json();
    setScanRes(res);
    load();
  };
  const clearAudit = async () => {
    await fetch("/firewall-api/audit", { method: "DELETE" });
    setNotice("Audit log cleared");
    load();
  };
  const policy = data?.policy ?? { mode: "balanced", injectPromptGuard: true, disabledRules: [] };
  const rules = data?.rules ?? [];
  const events = data?.recentEvents ?? [];
  return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { className: "pfw-panel", children: [
    /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { className: "pfw-head", children: [
      /* @__PURE__ */ (0, import_jsx_runtime.jsx)("strong", { children: "Prompt Firewall" }),
      /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { className: "pfw-row", children: [
        /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("select", { "aria-label": "Firewall Mode", value: policy.mode, onChange: (e) => updatePolicy({ mode: e.target.value }), children: [
          /* @__PURE__ */ (0, import_jsx_runtime.jsx)("option", { value: "strict", children: "Strict" }),
          /* @__PURE__ */ (0, import_jsx_runtime.jsx)("option", { value: "balanced", children: "Balanced" }),
          /* @__PURE__ */ (0, import_jsx_runtime.jsx)("option", { value: "audit", children: "Audit Only" })
        ] }),
        onClose && /* @__PURE__ */ (0, import_jsx_runtime.jsx)("button", { type: "button", onClick: onClose, children: "\xD7" })
      ] })
    ] }),
    /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("label", { className: "pfw-check", children: [
      /* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", { type: "checkbox", checked: policy.injectPromptGuard, onChange: (e) => updatePolicy({ injectPromptGuard: e.target.checked }) }),
      /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { children: "Inject anti-XPIA system guard block" })
    ] }),
    /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { className: "pfw-tabs", children: [
      /* @__PURE__ */ (0, import_jsx_runtime.jsx)("button", { type: "button", "aria-pressed": tab === "scanner", onClick: () => setTab("scanner"), children: "Scanner" }),
      /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", { type: "button", "aria-pressed": tab === "rules", onClick: () => setTab("rules"), children: [
        "Rules (",
        rules.filter((r) => r.enabled).length,
        "/",
        rules.length,
        ")"
      ] }),
      /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", { type: "button", "aria-pressed": tab === "audit", onClick: () => setTab("audit"), children: [
        "Audit (",
        events.length,
        ")"
      ] })
    ] }),
    tab === "scanner" && /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("form", { className: "pfw-scan", onSubmit: runScan, children: [
      /* @__PURE__ */ (0, import_jsx_runtime.jsx)("textarea", { rows: 4, value: sample, onChange: (e) => setSample(e.target.value), placeholder: "Paste untrusted text, shell command, or snippet to scan for XPIA, privilege escalation, or API key leaks..." }),
      /* @__PURE__ */ (0, import_jsx_runtime.jsx)("button", { type: "submit", className: "pfw-primary", children: "Scan Now" }),
      scanRes && /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { className: `pfw-result ${scanRes.findings?.length ? "bad" : "ok"}`, children: [
        /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("strong", { children: [
          scanRes.findings?.length ? scanRes.blocked ? "BLOCKED" : "AUDIT ALERT" : "CLEAN",
          " (",
          scanRes.latencyUs,
          "\xB5s)"
        ] }),
        (scanRes.findings || []).map((f) => /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { className: "pfw-finding", children: [
          "[",
          f.severity,
          "] ",
          f.id,
          ": ",
          f.description
        ] }, f.id))
      ] })
    ] }),
    tab === "rules" && /* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", { className: "pfw-list", children: rules.map((r) => /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("label", { className: "pfw-rule", children: [
      /* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", { type: "checkbox", checked: r.enabled, onChange: () => toggleRule(r.id, r.enabled) }),
      /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [
        /* @__PURE__ */ (0, import_jsx_runtime.jsx)("strong", { children: r.id }),
        " ",
        /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("small", { children: [
          "(",
          r.category,
          " \xB7 ",
          r.severity,
          ")"
        ] }),
        /* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", { children: r.description })
      ] })
    ] }, r.id)) }),
    tab === "audit" && /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { className: "pfw-list", children: [
      /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { className: "pfw-row", style: { justifyContent: "space-between", marginBottom: 8 }, children: [
        /* @__PURE__ */ (0, import_jsx_runtime.jsx)("small", { children: "Secrets are automatically redacted before logging." }),
        /* @__PURE__ */ (0, import_jsx_runtime.jsx)("button", { type: "button", onClick: clearAudit, children: "Clear" })
      ] }),
      !events.length && /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", { className: "pfw-muted", children: "No alerts recorded yet." }),
      events.map((ev, i) => /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { className: "pfw-event", children: [
        /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [
          /* @__PURE__ */ (0, import_jsx_runtime.jsx)("strong", { children: ev.blocked ? "BLOCKED" : "AUDIT" }),
          " \xB7 ",
          ev.rules?.join(", ")
        ] }),
        /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("small", { children: [
          ev.ts,
          " (",
          ev.source,
          ")"
        ] }),
        /* @__PURE__ */ (0, import_jsx_runtime.jsx)("code", { children: ev.sample })
      ] }, i))
    ] }),
    notice && /* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", { className: "pfw-notice", children: notice })
  ] });
}
function ModalHost({ store }) {
  const open = (0, import_react.useSyncExternalStore)(store.subscribe, store.getSnapshot, store.getSnapshot);
  if (!open) return null;
  return (0, import_react_dom.createPortal)(
    /* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", { className: "pfw-mask", onPointerDown: (e) => {
      if (e.target === e.currentTarget) store.close();
    }, children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", { className: "pfw-modal", children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(FirewallPanel, { onClose: store.close }) }) }),
    document.body
  );
}
function ToolbarBtn({ onOpen }) {
  return /* @__PURE__ */ (0, import_jsx_runtime.jsx)("button", { type: "button", className: "pfw-tbtn", title: "Prompt Firewall", "aria-label": "Prompt Firewall", onClick: onOpen, children: /* @__PURE__ */ (0, import_jsx_runtime.jsx)(ShieldIcon, {}) });
}
function apply(ctx) {
  const store = makeStore();
  ctx.effect(() => {
    const style = document.createElement("style");
    style.dataset.plugin = PLUGIN_ID;
    style.textContent = '.pfw-panel { padding:12px; color:#e6edf8; font:12px/1.5 system-ui,-apple-system,sans-serif; }\n.pfw-head { display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:8px; }\n.pfw-row { display:flex; align-items:center; gap:6px; }\n.pfw-panel select, .pfw-panel textarea { background:#0e1524; color:#e6edf8; border:1px solid #ffffff28; border-radius:6px; padding:6px 8px; font:inherit; }\n.pfw-panel textarea { width:100%; box-sizing:border-box; resize:vertical; }\n.pfw-panel button { padding:4px 10px; border-radius:6px; border:1px solid #ffffff26; background:#1a2438; color:#e6edf8; cursor:pointer; font-size:11px; }\n.pfw-primary { background:#2563eb33!important; border-color:#60a5fa88!important; color:#bfdbfe!important; }\n.pfw-check { display:flex; align-items:center; gap:8px; margin-bottom:10px; color:#b7c5df; }\n.pfw-tabs { display:flex; gap:6px; margin-bottom:10px; }\n.pfw-tabs button[aria-pressed="true"] { background:#60a5fa26; border-color:#60a5fa; color:#bfdbfe; }\n.pfw-scan { display:flex; flex-direction:column; gap:8px; }\n.pfw-result { padding:8px 10px; border-radius:8px; border:1px solid #ffffff24; }\n.pfw-result.ok { background:#122b22; border-color:#34d39955; color:#86efac; }\n.pfw-result.bad { background:#35161e; border-color:#f8717166; color:#fecaca; }\n.pfw-finding { margin-top:4px; font-size:11px; }\n.pfw-list { display:flex; flex-direction:column; gap:6px; max-height:360px; overflow-y:auto; }\n.pfw-rule { display:flex; gap:8px; align-items:flex-start; padding:6px 8px; border:1px solid #ffffff1a; border-radius:6px; background:#121928; }\n.pfw-rule small { color:#93a6c8; }\n.pfw-event { padding:7px 9px; border:1px solid #f8717133; border-radius:6px; background:#1b1218; display:flex; flex-direction:column; gap:3px; }\n.pfw-event code { font-size:11px; color:#f9d0d0; word-break:break-all; }\n.pfw-muted { color:#93a6c8; }\n.pfw-notice { margin-top:8px; padding:6px 8px; border-radius:6px; background:#1c2940; color:#93c5fd; font-size:11px; }\n.pfw-mask { position:fixed; inset:0; z-index:9998; background:#00000070; display:grid; place-items:center; padding:16px; }\n.pfw-modal { width:min(540px,100%); background:#0f1624; border:1px solid #2b3a59; border-radius:12px; box-shadow:0 16px 48px #000a; }\n.pfw-tbtn { width:28px; height:28px; display:inline-grid; place-items:center; border:0; border-radius:6px; background:transparent; color:inherit; cursor:pointer; }\n.pfw-tbtn:hover { background:#ffffff14; }\n';
    document.head.appendChild(style);
    return () => style.remove();
  }, "prompt-firewall: styles");
  ctx.effect(() => {
    const tabs = ctx.get("sidebarRightTabs");
    if (!tabs || typeof tabs.register !== "function") return () => {
    };
    return tabs.register({
      id: PLUGIN_ID,
      kind: TAB_KIND,
      priority: "extension",
      title: () => "Firewall",
      guide: [{ id: "prompt-firewall", order: 14, title: () => "Prompt Firewall", description: () => "Real-time XPIA, privilege escalation & secret leak scanner", icon: ShieldIcon }]
    });
  }, "prompt-firewall: right tab");
  ctx.effect(() => ctx.slots.inject("sidebar.right.pane.tab", () => ctx.slots.register(
    { name: "sidebar.right.pane.tab", key: PLUGIN_ID },
    () => /* @__PURE__ */ (0, import_jsx_runtime.jsx)(FirewallPanel, {})
  )), "prompt-firewall: tab body");
  ctx.effect(() => ctx.slots.inject("shell.overlay", () => ctx.slots.register(
    { name: "shell.overlay", id: "prompt-firewall-modal", order: 36, inject: () => ({ store }) },
    ModalHost
  )), "prompt-firewall: modal");
  ctx.effect(() => ctx.slots.inject("conversation.input.right", () => ctx.slots.register(
    { name: "conversation.input.right", id: "prompt-firewall-trigger", order: 87, inject: () => ({ onOpen: store.toggle }) },
    ToolbarBtn
  )), "prompt-firewall: trigger");
}
return module.exports;}});
//# sourceMappingURL=client.js.map
