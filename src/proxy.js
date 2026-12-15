import { canonicalIp } from './config.js';

const forwarded = ['forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto',
  'x-real-ip', 'cf-connecting-ip', 'true-client-ip', 'x-forma-client-cert'];

export function clientIdentity(config, req, privateListener) {
  const peer = canonicalIp(req.socket.remoteAddress);
  const headers = req.headersDistinct;
  if (!peer) return null;
  if (privateListener || !config.trustedProxy(peer)) {
    if (forwarded.some(name => name in headers)) return null;
    return peer;
  }

  if (headers['x-forwarded-for']?.length !== 1 || headers['x-forwarded-proto']?.length !== 1
      || headers['x-forwarded-proto'][0] !== 'https') return null;
  if (headers['x-forma-client-cert']) return null;
  return canonicalIp(headers['x-forwarded-for'][0]);
}
