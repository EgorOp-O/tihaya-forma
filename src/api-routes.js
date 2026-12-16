const definitions = [
  ['/api/workshops', 'GET', 'listWorkshops'],
  ['/api/bookings', 'POST', 'createBooking'],
  ['/api/admin/login', 'POST', 'adminLogin'],
  ['/api/admin/session', 'GET', 'getAdminSession'],
  ['/api/admin/logout', 'POST', 'adminLogout'],
  ['/api/admin/bookings', 'GET', 'listBookings'],
  ['/api/admin/bookings/{id}', 'PATCH', 'updateBookingStatus'],
  ['/api/admin/bookings/{id}/contact', 'POST', 'releaseBookingContact'],
  ['/api/admin/password', 'POST', 'changeAdminPassword'],
  ['/api/admin/sessions/revoke', 'POST', 'revokeAdminSessions'],
  ['/healthz', 'GET', 'health'],
];

const routes = new Map(definitions.map(([path, method, operation]) => [
  path, Object.freeze({ method, operation, allow: method === 'GET' ? 'GET, HEAD' : method }),
]));
export const apiMethods = new Map([...routes].map(([path, route]) => [path, route.allow]));

// Current route names are ASCII literals. Never decode a URL into a filesystem path.
export function canonicalPath(raw) {
  if (!/^\/[A-Za-z0-9._/-]*$/.test(raw) || raw.includes('//')) return null;
  const path = raw.length > 1 && raw.endsWith('/') ? raw.slice(0, -1) : raw;
  if (path.split('/').some(part => part === '.' || part === '..')) return null;
  return path;
}

export function adminResource(path) {
  return path === '/admin' || path.startsWith('/admin/') || path === '/api/admin' || path.startsWith('/api/admin/');
}

export function resolveApiRoute(path) {
  const match = /^\/api\/admin\/bookings\/([a-f0-9]{16})(\/contact)?$/.exec(path);
  if (!match) return path.includes('{') ? undefined : routes.get(path);
  const route = routes.get('/api/admin/bookings/{id}' + (match[2] ?? ''));
  return route && { ...route, id: match[1] };
}

// Older clients may omit Fetch Metadata. These checks supplement authentication,
// Origin and CSRF validation, and never grant access by themselves.
export function apiFetchAllowed(headers) {
  const mode = headers['sec-fetch-mode'];
  const dest = headers['sec-fetch-dest'];
  return (!mode || (mode.length === 1 && ['cors', 'same-origin'].includes(mode[0])))
    && (!dest || (dest.length === 1 && dest[0] === 'empty'));
}
