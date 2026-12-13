// Group only when the same pseudonymous subject and normalized route co-occur.
// No assumption that the activity proves an attack.
export function related(findings) {
  const groups = new Map();
  for (const f of findings) {
    if (!f.subject || !f.route) continue;
    const key = JSON.stringify([f.subject, f.route]);
    if (!groups.has(key)) groups.set(key, new Map());
    groups.get(key).set(f.kind, f);
  }
  return Array.from(groups.values())
    .filter((g) => g.size >= 2)
    .map((g) => Array.from(g.values()));
}
const metric = (v) => (Number.isSafeInteger(v) && v >= 0 ? v : null);
export function dailySummary(days = []) {
  return days
    .filter(
      (d) => typeof d.day === "string" && /^\d{4}-\d{2}-\d{2}$/.test(d.day),
    )
    .slice(0, 30)
    .map((d) => ({
      day: d.day,
      scans: metric(d.scans),
      peak: metric(d.peak),
      peakErrors: metric(d.peakErrors),
      peakChecked: metric(d.peakChecked),
      partial: metric(d.partial),
      routes: metric(d.routes),
      signals: metric(d.signals),
      high: metric(d.high),
    }));
}
