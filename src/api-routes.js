export const apiMethods = new Map([
  ['/api/workshops', 'GET, HEAD'],
  ['/api/bookings', 'POST'],
  ['/api/admin/login', 'POST'],
  ['/api/admin/session', 'GET, HEAD'],
  ['/api/admin/logout', 'POST'],
  ['/api/admin/bookings', 'GET, HEAD'],
  ['/api/admin/bookings/{id}', 'PATCH'],
  ['/api/admin/bookings/{id}/contact', 'POST'],
  ['/api/admin/password', 'POST'],
  ['/api/admin/sessions/revoke', 'POST'],
  ['/healthz', 'GET, HEAD'],
]);

export function apiRouteMethods(path) {
  const template = path.replace(/^(\/api\/admin\/bookings\/)[a-f0-9]{16}(\/contact)?$/, '$1{id}$2');
  return apiMethods.get(template);
}
