import { monitorEventLoopDelay, performance } from 'node:perf_hooks';

// Keep a fixed set of counters. No URL, headers or client data are recorded.
export function createTrafficMeter(clock = () => performance.now()) {
  let active = 0;
  let started = clock();
  const fresh = () => ({
    responses: {}, peakActive: active, aborted: 0, slow: 0, maxMs: 0,
    invalidInput: 0, authenticationRequired: 0, forbidden: 0, timedOut: 0, throttled: 0, unavailable: 0,
  });
  let window = fresh();
  return {
    track(res) {
      const start = clock();
      active++;
      window.peakActive = Math.max(window.peakActive, active);
      function complete() {
        res.off('finish', complete);
        res.off('close', complete);
        active--;
        const ms = clock() - start;
        window.maxMs = Math.max(window.maxMs, Math.ceil(ms));
        if (ms >= 1000) window.slow++;
        if (!res.writableFinished) {
          window.aborted++;
          return;
        }
        const family = Math.trunc(res.statusCode / 100) + 'xx';
        window.responses[family] = (window.responses[family] ?? 0) + 1;
        switch (res.statusCode) {
          case 400:
          case 413:
          case 415:
          case 422: window.invalidInput++; break;
          case 401: window.authenticationRequired++; break;
          case 403: window.forbidden++; break;
          case 408: window.timedOut++; break;
          case 429: window.throttled++; break;
          case 503: window.unavailable++; break;
        }
      }
      res.once('finish', complete);
      res.once('close', complete);
    },
    snapshot() {
      const now = clock();
      const sample = { intervalSeconds: Math.round((now - started) / 1000), active, ...window };
      started = now;
      window = fresh();
      return sample;
    },
  };
}

export function startMonitoring(audit) {
  const meter = createTrafficMeter();
  const delay = monitorEventLoopDelay({ resolution: 20 });
  delay.enable();
  setInterval(() => {
    audit('traffic_summary', {
      ...meter.snapshot(),
      peakRssMiB: Math.ceil(process.resourceUsage().maxRSS / 1024),
      loopP99Ms: Math.round(delay.percentile(99) / 1e6),
      loopMaxMs: Math.round(delay.max / 1e6),
    });
    delay.reset();
  }, 60000).unref();
  return meter;
}
