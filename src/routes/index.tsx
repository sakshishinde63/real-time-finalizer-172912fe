import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useMemo, useRef, useState } from "react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Legend, Pie, PieChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import {
  CLASSES, RULES, type AttackClass, type Conn, type Model, type Metrics, accuracy, detectionRate, emptyMetrics,
  falseAlarmRate, genConn, genDataset, mlPredict, precision, ruleDetect, trainModel, update,
} from "@/lib/nids";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "NIDS Live — Network Intrusion Detection Analysis" },
      { name: "description", content: "Real-time NSL-KDD intrusion detection: rule-based signatures vs a trained ML model, with live detection and false alarm rates." },
      { property: "og:title", content: "NIDS Live — Network Intrusion Detection Analysis" },
      { property: "og:description", content: "Compare rule-based detection with a machine learning model on live NSL-KDD style traffic." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: Dashboard,
});

const COLORS: Record<AttackClass, string> = { normal: "#34d399", DoS: "#f87171", Probe: "#fbbf24", R2L: "#a78bfa", U2R: "#f472b6" };
const pct = (v: number) => `${(v * 100).toFixed(1)}%`;
interface Row { c: Conn; rule: AttackClass; ruleId?: string | undefined; ml: AttackClass; conf: number }
interface Tick { t: string; normal: number; DoS: number; Probe: number; R2L: number; U2R: number }

function Dashboard() {
  const [model, setModel] = useState<Model | null>(null);
  const [eval_, setEval] = useState<{ rule: Metrics; ml: Metrics } | null>(null);
  const [running, setRunning] = useState(true);
  const [rate, setRate] = useState(20);
  const [rows, setRows] = useState<Row[]>([]);
  const [live, setLive] = useState({ rule: emptyMetrics(), ml: emptyMetrics() });
  const [ticks, setTicks] = useState<Tick[]>([]);
  const [proto, setProto] = useState<Record<string, number>>({ tcp: 0, udp: 0, icmp: 0 });
  const [ruleHits, setRuleHits] = useState<Record<string, number>>({});
  const burst = useRef<AttackClass | null>(null);

  useEffect(() => {
    const id = setTimeout(() => {
      const train = genDataset(4000), test = genDataset(2000);
      const m = trainModel(train, 25);
      let r = emptyMetrics(), l = emptyMetrics();
      for (const c of test) { r = update(r, c.label, ruleDetect(c).cls); l = update(l, c.label, mlPredict(m, c).cls); }
      setModel(m); setEval({ rule: r, ml: l });
    }, 50);
    return () => clearTimeout(id);
  }, []);

  useEffect(() => {
    if (!model || !running) return;
    const iv = setInterval(() => {
      const n = Math.max(1, Math.round(rate / 4));
      const batch: Row[] = [];
      for (let i = 0; i < n; i++) {
        const c = genConn(burst.current && Math.random() < 0.6 ? burst.current : undefined);
        const rd = ruleDetect(c), md = mlPredict(model, c);
        batch.push({ c, rule: rd.cls, ruleId: rd.rule?.id, ml: md.cls, conf: md.conf });
      }
      setRows(p => [...batch.reverse(), ...p].slice(0, 60));
      setLive(p => { let r = p.rule, l = p.ml; for (const b of batch) { r = update(r, b.c.label, b.rule); l = update(l, b.c.label, b.ml); } return { rule: r, ml: l }; });
      setProto(p => { const q = { ...p }; for (const b of batch) q[b.c.protocol] = (q[b.c.protocol] ?? 0) + 1; return q; });
      setRuleHits(p => { const q = { ...p }; for (const b of batch) if (b.ruleId) q[b.ruleId] = (q[b.ruleId] ?? 0) + 1; return q; });
      setTicks(p => {
        const t = new Date().toLocaleTimeString([], { minute: "2-digit", second: "2-digit" });
        const last = p[p.length - 1];
        const cur: Tick = last && last.t === t ? { ...last } : { t, normal: 0, DoS: 0, Probe: 0, R2L: 0, U2R: 0 };
        for (const b of batch) cur[b.c.label]++;
        return (last && last.t === t ? [...p.slice(0, -1), cur] : [...p, cur]).slice(-40);
      });
    }, 250);
    return () => clearInterval(iv);
  }, [model, running, rate]);

  const triggerBurst = (c: AttackClass) => { burst.current = c; setTimeout(() => (burst.current = null), 6000); };
  const reset = () => { setRows([]); setLive({ rule: emptyMetrics(), ml: emptyMetrics() }); setTicks([]); setProto({ tcp: 0, udp: 0, icmp: 0 }); setRuleHits({}); };

  const attackDist = useMemo(() => CLASSES.map(c => ({ name: c, value: live.rule.perClass[c].n })), [live]);
  const perClassCmp = useMemo(() => CLASSES.map(c => {
    const r = live.rule.perClass[c], m = live.ml.perClass[c];
    return { name: c, Rules: r.n ? +(r.hit / r.n * 100).toFixed(1) : 0, ML: m.n ? +(m.hit / m.n * 100).toFixed(1) : 0 };
  }), [live]);

  if (!model || !eval_) return (
    <div className="min-h-screen grid place-items-center bg-[#07090f] text-slate-300 font-mono">
      <div className="text-center"><div className="mx-auto mb-4 h-10 w-10 animate-spin rounded-full border-2 border-cyan-400 border-t-transparent" />Training model on NSL-KDD style records…</div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#07090f] text-slate-200 font-mono">
      <header className="border-b border-slate-800 px-6 py-4 flex flex-wrap items-center gap-4 justify-between">
        <div className="min-w-0">
          <h1 className="text-xl font-bold text-cyan-300 tracking-tight">NIDS//LIVE <span className="text-slate-500 font-normal text-sm">Network Intrusion Detection Analysis · NSL-KDD</span></h1>
          <p className="text-xs text-slate-500">Rule-based signatures vs softmax regression model · {live.rule.total.toLocaleString()} connections analysed</p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className={`flex items-center gap-1.5 ${running ? "text-emerald-400" : "text-slate-500"}`}><span className={`h-2 w-2 rounded-full ${running ? "bg-emerald-400 animate-pulse" : "bg-slate-600"}`} />{running ? "LIVE" : "PAUSED"}</span>
          <button onClick={() => setRunning(r => !r)} className="rounded border border-slate-700 px-3 py-1.5 hover:bg-slate-800">{running ? "Pause" : "Resume"}</button>
          <button onClick={reset} className="rounded border border-slate-700 px-3 py-1.5 hover:bg-slate-800">Reset</button>
          <label className="flex items-center gap-2">Rate <input type="range" min={4} max={100} value={rate} onChange={e => setRate(+e.target.value)} className="accent-cyan-400" /> {rate}/s</label>
        </div>
      </header>

      <main className="p-6 space-y-6">
        <section className="flex flex-wrap gap-2 text-xs items-center">
          <span className="text-slate-500">Simulate attack burst:</span>
          {(["DoS", "Probe", "R2L", "U2R"] as AttackClass[]).map(c => (
            <button key={c} onClick={() => triggerBurst(c)} className="rounded px-3 py-1.5 border" style={{ borderColor: COLORS[c], color: COLORS[c] }}>{c}</button>
          ))}
        </section>

        <section className="grid gap-4 md:grid-cols-2">
          {([["Rule-based detection", live.rule, eval_.rule, "text-amber-300"], ["ML model (softmax regression)", live.ml, eval_.ml, "text-cyan-300"]] as const).map(([title, m, ev, col]) => (
            <div key={title} className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
              <h2 className={`text-sm font-semibold mb-3 ${col}`}>{title}</h2>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <Stat label="Detection rate" v={pct(detectionRate(m))} sub={`offline ${pct(detectionRate(ev))}`} />
                <Stat label="False alarms" v={pct(falseAlarmRate(m))} sub={`offline ${pct(falseAlarmRate(ev))}`} />
                <Stat label="Precision" v={pct(precision(m))} sub={`offline ${pct(precision(ev))}`} />
                <Stat label="Class accuracy" v={pct(accuracy(m))} sub={`offline ${pct(accuracy(ev))}`} />
              </div>
              <div className="mt-3 grid grid-cols-4 gap-2 text-[11px] text-slate-400">
                <span>TP {m.tp}</span><span>FP {m.fp}</span><span>TN {m.tn}</span><span>FN {m.fn}</span>
              </div>
            </div>
          ))}
        </section>

        <section className="grid gap-4 lg:grid-cols-3">
          <Panel title="Traffic pattern (connections / sec by class)" className="lg:col-span-2">
            <ResponsiveContainer width="100%" height={240}>
              <AreaChart data={ticks}>
                <CartesianGrid stroke="#1e293b" /><XAxis dataKey="t" stroke="#64748b" fontSize={10} /><YAxis stroke="#64748b" fontSize={10} />
                <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid #334155" }} />
                {CLASSES.map(c => <Area key={c} type="monotone" dataKey={c} stackId="1" stroke={COLORS[c]} fill={COLORS[c]} fillOpacity={0.35} isAnimationActive={false} />)}
              </AreaChart>
            </ResponsiveContainer>
          </Panel>
          <Panel title="Attack type distribution">
            <ResponsiveContainer width="100%" height={240}>
              <PieChart>
                <Pie data={attackDist} dataKey="value" nameKey="name" innerRadius={50} outerRadius={85} isAnimationActive={false}>
                  {attackDist.map(d => <Cell key={d.name} fill={COLORS[d.name as AttackClass]} />)}
                </Pie>
                <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid #334155" }} /><Legend wrapperStyle={{ fontSize: 11 }} />
              </PieChart>
            </ResponsiveContainer>
          </Panel>
        </section>

        <section className="grid gap-4 lg:grid-cols-3">
          <Panel title="Per-class recall: Rules vs ML (%)" className="lg:col-span-2">
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={perClassCmp}>
                <CartesianGrid stroke="#1e293b" /><XAxis dataKey="name" stroke="#64748b" fontSize={11} /><YAxis stroke="#64748b" fontSize={10} domain={[0, 100]} />
                <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid #334155" }} /><Legend wrapperStyle={{ fontSize: 11 }} />
                <Bar dataKey="Rules" fill="#fbbf24" isAnimationActive={false} /><Bar dataKey="ML" fill="#22d3ee" isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </Panel>
          <Panel title="Protocols">
            <div className="space-y-3 pt-2">
              {Object.entries(proto).map(([p, n]) => {
                const tot = Object.values(proto).reduce((a, b) => a + b, 0) || 1;
                return <div key={p}><div className="flex justify-between text-xs mb-1"><span className="uppercase">{p}</span><span>{n} · {pct(n / tot)}</span></div>
                  <div className="h-2 rounded bg-slate-800"><div className="h-2 rounded bg-cyan-400" style={{ width: `${(n / tot) * 100}%` }} /></div></div>;
              })}
              <p className="text-[11px] text-slate-500 pt-2">Model: {model.W.length}-class softmax, {model.W[0]?.length ?? 0} weights/class, {model.epochs} epochs, train acc {pct(model.trainAcc)}</p>
            </div>
          </Panel>
        </section>

        <Panel title="Detection rules">
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="text-slate-500 text-left"><tr><th className="py-1 pr-3">ID</th><th className="pr-3">Signature</th><th className="pr-3">Class</th><th className="pr-3">Condition</th><th className="text-right">Hits</th></tr></thead>
              <tbody>{RULES.map(r => <tr key={r.id} className="border-t border-slate-800"><td className="py-1.5 pr-3">{r.id}</td><td className="pr-3">{r.name}</td><td className="pr-3" style={{ color: COLORS[r.target] }}>{r.target}</td><td className="pr-3 text-slate-400">{r.desc}</td><td className="text-right">{ruleHits[r.id] ?? 0}</td></tr>)}</tbody>
            </table>
          </div>
        </Panel>

        <Panel title="Live connection feed">
          <div className="overflow-x-auto max-h-96 overflow-y-auto">
            <table className="w-full text-xs">
              <thead className="text-slate-500 text-left sticky top-0 bg-[#0b0f19]"><tr>
                {["#", "proto", "service", "flag", "src_bytes", "count", "serror", "truth", "rules", "ML (conf)"].map(h => <th key={h} className="py-1 pr-3 font-normal">{h}</th>)}
              </tr></thead>
              <tbody>{rows.map(({ c, rule, ml, conf }) => (
                <tr key={c.id} className="border-t border-slate-800/70">
                  <td className="py-1 pr-3 text-slate-500">{c.id}</td><td className="pr-3">{c.protocol}</td><td className="pr-3">{c.service}</td><td className="pr-3">{c.flag}</td>
                  <td className="pr-3">{c.src_bytes}</td><td className="pr-3">{c.count}</td><td className="pr-3">{c.serror_rate.toFixed(2)}</td>
                  <td className="pr-3" style={{ color: COLORS[c.label] }}>{c.label === "normal" ? "normal" : `${c.label}/${c.attack}`}</td>
                  <td className="pr-3"><Verdict pred={rule} truth={c.label} /></td>
                  <td className="pr-3"><Verdict pred={ml} truth={c.label} /> <span className="text-slate-500">{(conf * 100).toFixed(0)}%</span></td>
                </tr>))}</tbody>
            </table>
          </div>
        </Panel>
        <p className="text-[11px] text-slate-600">Records are generated live following NSL-KDD's 41-feature schema subset and attack families (DoS, Probe, R2L, U2R). "Offline" figures come from a held-out test set of 2,000 records.</p>
      </main>
    </div>
  );
}

function Stat({ label, v, sub }: { label: string; v: string; sub: string }) {
  return <div className="rounded border border-slate-800 p-2"><div className="text-[10px] uppercase text-slate-500">{label}</div><div className="text-lg font-bold">{v}</div><div className="text-[10px] text-slate-500">{sub}</div></div>;
}
function Panel({ title, children, className = "" }: { title: string; children: React.ReactNode; className?: string }) {
  return <div className={`rounded-lg border border-slate-800 bg-slate-900/40 p-4 ${className}`}><h3 className="text-xs uppercase tracking-wider text-slate-400 mb-3">{title}</h3>{children}</div>;
}
function Verdict({ pred, truth }: { pred: AttackClass; truth: AttackClass }) {
  const ok = pred === truth;
  return <span className={ok ? "text-emerald-400" : (pred === "normal" ? "text-red-400" : "text-amber-400")}>{pred}{ok ? " ✓" : pred === "normal" ? " (miss)" : truth === "normal" ? " (false alarm)" : " ✗"}</span>;
}
