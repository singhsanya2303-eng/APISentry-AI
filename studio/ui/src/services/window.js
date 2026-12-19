// One snapshot contract for the status strip, first-run guide and exported JSON.
export function coverage(d, offline = false, now = Date.now()/1000) {
  const s = d.current;
  const end = Number.isSafeInteger(s?.end) && s.end > 0 && s.end < 253402300800 ? s.end : null;
  const simulation = d.mode === "Simulation";
  const status = offline ? "Offline" : d.problem ? "Failed" : simulation ? "Simulation" :
    !end ? "Waiting" : now-end > 150 || end-now > 60 ? "Stale" :
    !Number.isSafeInteger(s.count) || s.count < 0 ? "Failed" : !s.count ? "Empty" : "Live";
  const partial = Boolean(s?.invalid || s?.truncated || d.capture?.pending ||
    ["Backlog","Missing","Mismatch","Retrying"].includes(d.capture?.state));
  return {
    status, simulation, partial,
    startUTC: end ? new Date((end-900)*1000).toISOString() : null,
    endUTC: end ? new Date(end*1000).toISOString() : null,
    endExclusive: true, minutes: 15,
    requests: Number.isSafeInteger(s?.count) && s.count>=0 ? s.count : null,
    ageSeconds: end ? Math.round(now-end) : null,
  };
}
export function reviewWindow(review) {
  if (!Number.isSafeInteger(review?.end) || review.end<=0 || review.end>=8640000000000000 ||
      ![15,60,360,1440].includes(review.minutes)) return null;
  return {
    startUTC:new Date(review.end-60000*review.minutes).toISOString(),
    endUTC:new Date(review.end).toISOString(),
  };
}
