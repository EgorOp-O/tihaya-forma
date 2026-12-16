// Read-only probes. Do not retain response cookies, request tokens or page contents.
const probes = [
  ['/healthz', 'application/json', text => JSON.parse(text).status === 'ok'],
  ['/api/workshops', 'application/json', text => {
    const { workshops } = JSON.parse(text);
    return Array.isArray(workshops) && workshops.length > 0 &&
      workshops.every(item => typeof item.slug === 'string' && typeof item.title === 'string');
  }],
  ['/booking', 'text/html', text => text.includes('id="booking-form"') && text.includes('name="csrf_token"')],
];

export async function checkPublicPages(origin, fetchPage = fetch) {
  if (origin.protocol !== 'https:' || origin.href !== origin.origin + '/') throw new Error('Invalid public origin');
  return Promise.all(probes.map(async ([path, mime, validate]) => {
    const start = performance.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    let ok = false;
    try {
      const response = await fetchPage(new URL(path, origin), {
        signal: controller.signal, redirect: 'error', credentials: 'omit', cache: 'no-store',
      });
      if (response.status === 200 && response.headers.get('content-type')?.split(';')[0].trim() === mime) {
        const chunks = [];
        let length = 0;
        for await (const chunk of response.body) {
          length += chunk.length;
          if (length > 65536) throw new Error('Response limit');
          chunks.push(chunk);
        }
        ok = validate(Buffer.concat(chunks).toString('utf8'));
      }
    } catch {
      ok = false;
    } finally {
      clearTimeout(timer);
      controller.abort();
    }
    return { path, ok, ms: Math.round(performance.now() - start) };
  }));
}
