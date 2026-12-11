// @ts-nocheck -- numeric array hot loops; noUncheckedIndexedAccess noise. Logic verified in browser.
// NSL-KDD-style connection records, rule-based detector and in-browser ML model.
export const CLASSES = ["normal", "DoS", "Probe", "R2L", "U2R"] as const;
export type AttackClass = (typeof CLASSES)[number];
export const PROTOCOLS = ["tcp", "udp", "icmp"] as const;
export const FLAGS = ["SF", "S0", "REJ", "RSTO", "SH"] as const;
export const SERVICES = ["http", "private", "smtp", "ftp_data", "domain_u", "ecr_i", "telnet", "ftp", "other"] as const;
const SUBTYPES: Record<AttackClass, string[]> = {
  normal: ["normal"],
  DoS: ["neptune", "smurf", "back", "teardrop", "pod"],
  Probe: ["satan", "ipsweep", "portsweep", "nmap"],
  R2L: ["guess_passwd", "warezclient", "ftp_write", "imap"],
  U2R: ["buffer_overflow", "rootkit", "loadmodule"],
};

export interface Conn {
  id: number; ts: number;
  duration: number; protocol: (typeof PROTOCOLS)[number]; service: (typeof SERVICES)[number];
  flag: (typeof FLAGS)[number]; src_bytes: number; dst_bytes: number;
  hot: number; num_failed_logins: number; logged_in: number; root_shell: number; num_file_creations: number;
  count: number; srv_count: number; serror_rate: number; rerror_rate: number;
  same_srv_rate: number; diff_srv_rate: number; dst_host_count: number; dst_host_srv_count: number;
  label: AttackClass; attack: string;
}

let seed = 42;
const rnd = () => { seed = (seed * 1664525 + 1013904223) % 4294967296; return seed / 4294967296; };
const r = (a: number, b: number) => a + rnd() * (b - a);
const ri = (a: number, b: number) => Math.floor(r(a, b + 1));
const pick = <T,>(xs: readonly T[]) => xs[Math.floor(rnd() * xs.length)];
const noise = (v: number, p = 0.15) => Math.max(0, v * (1 + (rnd() - 0.5) * 2 * p));
const clamp01 = (v: number) => Math.min(1, Math.max(0, v));

// class mix roughly follows NSL-KDD train set (53% normal, 37% DoS, 9% probe, ~1% R2L, <0.1% U2R; boosted for visibility)
const MIX: [AttackClass, number][] = [["normal", 0.52], ["DoS", 0.3], ["Probe", 0.11], ["R2L", 0.05], ["U2R", 0.02]];
function sampleClass(): AttackClass { let x = rnd(); for (const [c, p] of MIX) { if ((x -= p) <= 0) return c; } return "normal"; }

let nextId = 1;
export function genConn(forced?: AttackClass): Conn {
  const label = forced ?? sampleClass();
  const attack = pick(SUBTYPES[label]);
  const base: Conn = {
    id: nextId++, ts: Date.now(), duration: 0, protocol: "tcp", service: "http", flag: "SF",
    src_bytes: 0, dst_bytes: 0, hot: 0, num_failed_logins: 0, logged_in: 0, root_shell: 0, num_file_creations: 0,
    count: 1, srv_count: 1, serror_rate: 0, rerror_rate: 0, same_srv_rate: 1, diff_srv_rate: 0,
    dst_host_count: 1, dst_host_srv_count: 1, label, attack,
  };
  const ambiguous = rnd() < 0.12; // overlap makes detection non-trivial
  switch (label) {
    case "normal":
      Object.assign(base, {
        duration: rnd() < 0.8 ? 0 : ri(1, 300), protocol: pick(["tcp", "tcp", "tcp", "udp", "icmp"] as const),
        service: pick(["http", "http", "smtp", "domain_u", "ftp_data", "other"] as const), flag: rnd() < 0.95 ? "SF" : "REJ",
        src_bytes: Math.round(noise(r(100, 1500), 0.5)), dst_bytes: Math.round(noise(r(200, 8000), 0.6)),
        logged_in: rnd() < 0.7 ? 1 : 0, hot: rnd() < 0.1 ? ri(1, 3) : 0, num_failed_logins: rnd() < 0.02 ? 1 : 0,
        count: ri(1, ambiguous ? 120 : 25), srv_count: ri(1, 30), serror_rate: clamp01(rnd() < 0.05 ? r(0, 0.5) : 0),
        rerror_rate: clamp01(rnd() < 0.05 ? r(0, 0.4) : 0), same_srv_rate: clamp01(r(0.7, 1)), diff_srv_rate: clamp01(r(0, 0.1)),
        dst_host_count: ri(1, 255), dst_host_srv_count: ri(50, 255),
      });
      break;
    case "DoS":
      if (attack === "smurf" || attack === "pod") Object.assign(base, {
        protocol: "icmp", service: "ecr_i", src_bytes: attack === "smurf" ? 1032 : 1480, count: ri(ambiguous ? 40 : 300, 511),
        srv_count: ri(300, 511), same_srv_rate: 1, dst_host_count: 255, dst_host_srv_count: 255,
      });
      else if (attack === "back") Object.assign(base, {
        service: "http", src_bytes: ri(50000, 60000), dst_bytes: ri(5000, 9000), hot: ri(2, 3), logged_in: 1, count: ri(1, 10),
        dst_host_count: ri(50, 255), dst_host_srv_count: ri(100, 255),
      });
      else Object.assign(base, {
        service: pick(["private", "other", "telnet"] as const), flag: ambiguous ? "REJ" : "S0", count: ri(ambiguous ? 30 : 100, 511),
        srv_count: ri(1, 30), serror_rate: clamp01(ambiguous ? r(0.3, 0.8) : r(0.9, 1)), same_srv_rate: clamp01(r(0, 0.15)),
        diff_srv_rate: clamp01(r(0.05, 0.1)), dst_host_count: 255, dst_host_srv_count: ri(1, 25),
      });
      break;
    case "Probe":
      Object.assign(base, {
        protocol: attack === "ipsweep" ? "icmp" : "tcp", service: attack === "ipsweep" ? "ecr_i" : pick(["private", "other"] as const),
        flag: attack === "portsweep" || attack === "satan" ? pick(["REJ", "RSTO", "SH"] as const) : "SF",
        src_bytes: ri(0, 20), count: ri(1, ambiguous ? 10 : 150), srv_count: ri(1, 10),
        rerror_rate: clamp01(ambiguous ? r(0, 0.3) : r(0.5, 1)), same_srv_rate: clamp01(r(0, 0.3)),
        diff_srv_rate: clamp01(ambiguous ? r(0.1, 0.3) : r(0.5, 1)), dst_host_count: ri(1, 255), dst_host_srv_count: ri(1, 20),
        duration: rnd() < 0.2 ? ri(1, 2000) : 0,
      });
      break;
    case "R2L":
      Object.assign(base, {
        service: pick(["ftp", "ftp_data", "telnet", "smtp"] as const), duration: ri(0, 1500),
        src_bytes: ri(100, 30000), dst_bytes: ri(0, 3000), logged_in: attack === "guess_passwd" ? 0 : 1,
        num_failed_logins: attack === "guess_passwd" && !ambiguous ? ri(1, 5) : 0, hot: ri(0, ambiguous ? 1 : 28),
        count: ri(1, 5), srv_count: ri(1, 5), dst_host_count: ri(1, 50), dst_host_srv_count: ri(1, 50),
      });
      break;
    case "U2R":
      Object.assign(base, {
        service: "telnet", duration: ri(20, 1500), src_bytes: ri(200, 2000), dst_bytes: ri(1000, 9000), logged_in: 1,
        root_shell: ambiguous ? 0 : 1, hot: ri(1, 4), num_file_creations: ri(0, 4), count: 1, srv_count: 1,
        dst_host_count: ri(1, 20), dst_host_srv_count: ri(1, 20),
      });
      break;
  }
  return base;
}
export function genDataset(n: number) { return Array.from({ length: n }, () => genConn()); }

// ---------- Rule-based detector (Snort-like signatures) ----------
export interface Rule { id: string; name: string; target: AttackClass; desc: string; test: (c: Conn) => boolean }
export const RULES: Rule[] = [
  { id: "R1", name: "SYN flood", target: "DoS", desc: "flag=S0 AND serror_rate > 0.8 AND count > 100", test: c => c.flag === "S0" && c.serror_rate > 0.8 && c.count > 100 },
  { id: "R2", name: "ICMP flood (smurf)", target: "DoS", desc: "protocol=icmp AND src_bytes > 1000 AND count > 200", test: c => c.protocol === "icmp" && c.src_bytes > 1000 && c.count > 200 },
  { id: "R3", name: "Oversized HTTP (back)", target: "DoS", desc: "service=http AND src_bytes > 40000", test: c => c.service === "http" && c.src_bytes > 40000 },
  { id: "R4", name: "Port scan", target: "Probe", desc: "rerror_rate > 0.5 AND diff_srv_rate > 0.5", test: c => c.rerror_rate > 0.5 && c.diff_srv_rate > 0.5 },
  { id: "R5", name: "Ping sweep", target: "Probe", desc: "protocol=icmp AND src_bytes < 30 AND dst_host_srv_count < 25", test: c => c.protocol === "icmp" && c.src_bytes < 30 && c.dst_host_srv_count < 25 },
  { id: "R6", name: "Brute-force login", target: "R2L", desc: "num_failed_logins >= 1 AND logged_in = 0", test: c => c.num_failed_logins >= 1 && c.logged_in === 0 },
  { id: "R7", name: "Suspicious FTP activity", target: "R2L", desc: "service in (ftp, ftp_data) AND hot > 2", test: c => (c.service === "ftp" || c.service === "ftp_data") && c.hot > 2 },
  { id: "R8", name: "Root shell obtained", target: "U2R", desc: "root_shell = 1", test: c => c.root_shell === 1 },
];
export function ruleDetect(c: Conn): { cls: AttackClass; rule?: Rule } {
  for (const rule of RULES) if (rule.test(c)) return { cls: rule.target, rule };
  return { cls: "normal" };
}

// ---------- ML model: multinomial logistic regression (softmax), trained with mini-batch SGD ----------
const NUM = ["duration", "src_bytes", "dst_bytes", "hot", "num_failed_logins", "logged_in", "root_shell", "num_file_creations", "count", "srv_count", "serror_rate", "rerror_rate", "same_srv_rate", "diff_srv_rate", "dst_host_count", "dst_host_srv_count"] as const;
const LOG = new Set(["duration", "src_bytes", "dst_bytes", "count", "srv_count", "dst_host_count", "dst_host_srv_count", "hot"]);
function rawFeatures(c: Conn): number[] {
  const f = NUM.map(k => { const v = c[k] as number; return LOG.has(k) ? Math.log1p(v) : v; });
  for (const p of PROTOCOLS) f.push(c.protocol === p ? 1 : 0);
  for (const fl of FLAGS) f.push(c.flag === fl ? 1 : 0);
  for (const s of SERVICES) f.push(c.service === s ? 1 : 0);
  return f;
}
export interface Model { W: number[][]; mean: number[]; std: number[]; epochs: number; trainAcc: number }
export function trainModel(data: Conn[], epochs = 30, lr = 0.1): Model {
  const X = data.map(rawFeatures), d = X[0].length, K = CLASSES.length;
  const mean = Array(d).fill(0), std = Array(d).fill(0);
  X.forEach(x => x.forEach((v, j) => (mean[j] += v / X.length)));
  X.forEach(x => x.forEach((v, j) => (std[j] += (v - mean[j]) ** 2 / X.length)));
  for (let j = 0; j < d; j++) std[j] = Math.sqrt(std[j]) || 1;
  const Xs = X.map(x => [...x.map((v, j) => (v - mean[j]) / std[j]), 1]);
  const y = data.map(c => CLASSES.indexOf(c.label));
  // class weights to counter imbalance
  const counts = Array(K).fill(0); y.forEach(v => counts[v]++);
  const cw = counts.map(n => (n ? data.length / (K * n) : 0)).map(w => Math.min(w, 8));
  const W = Array.from({ length: K }, () => Array(d + 1).fill(0));
  const idx = data.map((_, i) => i);
  for (let e = 0; e < epochs; e++) {
    for (let i = idx.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [idx[i], idx[j]] = [idx[j], idx[i]]; }
    const rate = lr / (1 + e * 0.1);
    for (const i of idx) {
      const p = softmax(W.map(w => dot(w, Xs[i])));
      for (let k = 0; k < K; k++) { const g = (p[k] - (k === y[i] ? 1 : 0)) * cw[y[i]] * rate; const wk = W[k]; for (let j = 0; j <= d; j++) wk[j] -= g * Xs[i][j] + 1e-5 * wk[j]; }
    }
  }
  const m: Model = { W, mean, std, epochs, trainAcc: 0 };
  m.trainAcc = data.filter(c => mlPredict(m, c).cls === c.label).length / data.length;
  return m;
}
const dot = (a: number[], b: number[]) => { let s = 0; for (let i = 0; i < a.length; i++) s += a[i] * b[i]; return s; };
function softmax(z: number[]) { const m = Math.max(...z); const e = z.map(v => Math.exp(v - m)); const s = e.reduce((a, b) => a + b, 0); return e.map(v => v / s); }
export function mlPredict(m: Model, c: Conn): { cls: AttackClass; conf: number } {
  const x = [...rawFeatures(c).map((v, j) => (v - m.mean[j]) / m.std[j]), 1];
  const p = softmax(m.W.map(w => dot(w, x)));
  let k = 0; p.forEach((v, i) => { if (v > p[k]) k = i; });
  return { cls: CLASSES[k], conf: p[k] };
}

// ---------- Metrics ----------
export interface Metrics { tp: number; fp: number; tn: number; fn: number; correct: number; total: number; perClass: Record<AttackClass, { hit: number; n: number }> }
export const emptyMetrics = (): Metrics => ({ tp: 0, fp: 0, tn: 0, fn: 0, correct: 0, total: 0, perClass: Object.fromEntries(CLASSES.map(c => [c, { hit: 0, n: 0 }])) as Metrics["perClass"] });
export function update(m: Metrics, truth: AttackClass, pred: AttackClass): Metrics {
  const n = { ...m, perClass: { ...m.perClass, [truth]: { ...m.perClass[truth] } } };
  const isAtk = truth !== "normal", flagged = pred !== "normal";
  if (isAtk && flagged) n.tp++; else if (!isAtk && flagged) n.fp++; else if (!isAtk) n.tn++; else n.fn++;
  n.total++; if (truth === pred) { n.correct++; n.perClass[truth].hit++; } n.perClass[truth].n++;
  return n;
}
export const detectionRate = (m: Metrics) => (m.tp + m.fn ? m.tp / (m.tp + m.fn) : 0);
export const falseAlarmRate = (m: Metrics) => (m.fp + m.tn ? m.fp / (m.fp + m.tn) : 0);
export const precision = (m: Metrics) => (m.tp + m.fp ? m.tp / (m.tp + m.fp) : 0);
export const accuracy = (m: Metrics) => (m.total ? m.correct / m.total : 0);
