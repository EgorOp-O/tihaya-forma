import { X509Certificate } from 'node:crypto';
import { canonicalIp } from './config.js';
import { adminClientAllowed, certificateMatches } from './tls.js';

const forwarded = ['forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto',
  'x-real-ip', 'cf-connecting-ip', 'true-client-ip', 'x-forma-client-cert'];

export function clientIdentity(config, req) {
  const peer = canonicalIp(req.socket.remoteAddress);
  const headers = req.headersDistinct;
  if (!peer) return null;
  if (!config.trustedProxy(peer)) {
    if (forwarded.some(name => name in headers)) return null;
    return { ip: peer, adminTransport: () => adminClientAllowed(config, req.socket) };
  }

  if (headers['x-forwarded-for']?.length !== 1 || headers['x-forwarded-proto']?.length !== 1
      || headers['x-forwarded-proto'][0] !== 'https') return null;
  const ip = canonicalIp(headers['x-forwarded-for'][0]);
  if (!ip) return null;
  return { ip, adminTransport: () => {
    if (!config.proxyCertificate || !req.socket.authorized
        || !certificateMatches(req.socket.getPeerX509Certificate(), config.proxyCertificate)
        || headers['x-forma-client-cert']?.length !== 1) return false;
    try {
      const cert = new X509Certificate(decodeURIComponent(headers['x-forma-client-cert'][0]));
      return certificateMatches(cert, config.adminCertFingerprint);
    } catch { return false; }
  } };
}
