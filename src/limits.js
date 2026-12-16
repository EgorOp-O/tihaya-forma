export function networkKey(ip) {
  if (!ip.includes(':')) return ip;
  const [left, right] = ip.split('::');
  const head = left ? left.split(':') : [];
  if (right !== undefined) {
    const tail = right ? right.split(':') : [];
    head.push(...Array(8 - head.length - tail.length).fill('0'), ...tail);
  }
  return head.slice(0, 4).join(':');
}

export function createRateLimiter({ interval, maxTotal, perNetwork }) {
  const requests = new Map();
  let expiresAt = 0;
  let remaining = 0;
  return (ip, now = Date.now()) => {
    if (expiresAt <= now) {
      requests.clear();
      remaining = maxTotal;
      expiresAt = now + interval;
    }
    const key = networkKey(ip);
    const used = requests.get(key) ?? 0;
    if (remaining === 0 || used >= perNetwork) return Math.ceil((expiresAt - now) / 1000);
    requests.set(key, used + 1);
    remaining--;
    return 0;
  };
}

export function createBookingLimiter() {
  return createRateLimiter({ interval: 10 * 60 * 1000, maxTotal: 1024, perNetwork: 8 });
}

export function createConcurrencyLimiter(perNetwork, maxTotal = Infinity) {
  const active = new Map();
  let total = 0;
  return ip => {
    const key = networkKey(ip);
    const inUse = active.get(key) ?? 0;
    if (total >= maxTotal || inUse >= perNetwork) return null;
    active.set(key, inUse + 1);
    total++;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      total--;
      const count = active.get(key);
      if (count === 1) active.delete(key);
      else active.set(key, count - 1);
    };
  };
}
