import { useState } from "react";
import { NavLink, Navigate, Route, Routes } from "react-router-dom";
import Overview from "./pages/Overview";
import LiveLogs from "./pages/LiveLogs";
import ThreatDetection from "./pages/ThreatDetection";
import Investigation from "./pages/Investigation";
import Settings from "./pages/Settings";

const NAV = [
  { to: "/overview", label: "Overview", icon: "▦" },
  { to: "/logs", label: "Live Logs", icon: "≣" },
  { to: "/threats", label: "Threat Detection", icon: "⚠" },
  { to: "/investigation", label: "Incident Investigation", icon: "⌕" },
  { to: "/settings", label: "Settings", icon: "⚙" },
];

export default function App() {
  const [open, setOpen] = useState(false);
  return (
    <div className="flex h-full">
      <aside className={`fixed inset-y-0 left-0 z-40 w-60 shrink-0 flex-col border-r border-ink-700 bg-ink-900 md:static md:flex ${open ? "flex" : "hidden"}`}>
        <div className="flex items-center gap-2 border-b border-ink-700 px-4 py-4">
          <span className="grid h-8 w-8 place-items-center rounded-md bg-accent/15 text-accent">◈</span>
          <div>
            <div className="text-sm font-semibold text-slate-100">Log Sentry</div>
            <div className="text-[11px] text-slate-500">Log monitoring prototype</div>
          </div>
        </div>
        <nav className="flex-1 space-y-0.5 p-2" aria-label="Main">
          {NAV.map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              onClick={() => setOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-2.5 rounded-md px-3 py-2 text-sm transition-colors ${
                  isActive ? "bg-accent/15 text-accent" : "text-slate-400 hover:bg-ink-800 hover:text-slate-100"}`}
            >
              <span className="w-4 text-center">{n.icon}</span>
              {n.label}
            </NavLink>
          ))}
        </nav>
        <p className="border-t border-ink-700 p-3 text-[11px] leading-snug text-slate-500">
          All events shown are synthetic demo data. No real system logs are read.
        </p>
      </aside>
      {open && <div className="fixed inset-0 z-30 bg-black/50 md:hidden" onClick={() => setOpen(false)} />}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center gap-3 border-b border-ink-700 bg-ink-900 px-4 py-2 md:hidden">
          <button className="btn !px-2" onClick={() => setOpen(true)} aria-label="Open navigation">☰</button>
          <span className="text-sm font-semibold">Log Sentry</span>
        </header>
        <main className="min-w-0 flex-1 overflow-y-auto overflow-x-hidden p-4 md:p-6">
          <Routes>
            <Route path="/" element={<Navigate to="/overview" replace />} />
            <Route path="/overview" element={<Overview />} />
            <Route path="/logs" element={<LiveLogs />} />
            <Route path="/threats" element={<ThreatDetection />} />
            <Route path="/investigation" element={<Investigation />} />
            <Route path="/investigation/:alertId" element={<Investigation />} />
            <Route path="/settings" element={<Settings />} />
            <Route path="*" element={<Navigate to="/overview" replace />} />
          </Routes>
        </main>
      </div>
    </div>
  );
}
