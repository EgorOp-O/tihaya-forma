import { createHash } from 'node:crypto';
import { appScript, stylesheet } from '../src/assets.js';

const digest = file => bytes => 'sha384-' + createHash('sha384').update(bytes).digest('base64') === file.integrity;

// Read-only probes. Do not retain response cookies, request tokens or page contents.
const probes = [
  ['/healthz', 'application/json', bytes => JSON.parse(bytes.toString()).status === 'ok'],
  ['/api/workshops', 'application/json', bytes => {
    const { workshops } = JSON.parse(bytes.toString());
    return Array.isArray(workshops) && workshops.length > 0 &&
      workshops.every(item => typeof item.slug === 'string' && typeof item.title === 'string');
  }],
  ['/booking', 'text/html', (bytes, headers) => {
    const text = bytes.toString();
    return text.includes('id="booking-form"') && text.includes('name="csrf_token"')
      && text.includes(`href="${stylesheet.path}" integrity="${stylesheet.integrity}"`)
      && text.includes(`src="${appScript.path}" integrity="${appScript.integrity}"`)
      && headers.get('content-security-policy')?.includes(`script-src '${appScript.integrity}'`) === true;
  }],
  [stylesheet.path, 'text/css', digest(stylesheet), 512 * 1024],
  [appScript.path, 'text/javascript', digest(appScript), 1024 * 1024],
  ['/admin', null],
  ['/api/admin/session', null],
];

export async function checkPublicPages(origin, fetchPage = fetch) {
  if (origin.protocol !== 'https:' || origin.href !== origin.origin + '/') throw new Error('Invalid public origin');
  return Promise.all(probes.map(async ([path, mime, validate, maxBytes = 65536]) => {
    const start = performance.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    let ok = false;
    try {
      const response = await fetchPage(new URL(path, origin), {
        signal: controller.signal, redirect: 'error', credentials: 'omit', cache: 'no-store',
      });
      const { headers } = response;
      const noStore = /(?:^|,)\s*no-store\s*(?:,|$)/i.test(headers.get('cache-control') ?? '');
      const protectedResponse = headers.get('x-content-type-options') === 'nosniff'
        && /^max-age=[1-9]\d*(?:;|$)/i.test(headers.get('strict-transport-security') ?? '');
      if (!mime) {
        ok = protectedResponse && response.status === 404 && noStore && !headers.has('set-cookie') && !headers.has('location');
        await response.body?.cancel();
      } else if (protectedResponse && (noStore || path.startsWith('/assets/')) &&
          response.status === 200 && headers.get('content-type')?.split(';')[0].trim() === mime) {
        const chunks = [];
        let length = 0;
        for await (const chunk of response.body) {
          length += chunk.length;
          if (length > maxBytes) throw new Error('Response limit');
          chunks.push(chunk);
        }
        ok = validate(Buffer.concat(chunks), headers);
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
