/** Small HTTP helpers shared by all servers. */

/** Throw this from a route handler to send a JSON error response. */
export class HttpError extends Error {
  constructor(status, error, message) {
    super(message ?? error);
    this.status = status;
    this.error = error;
  }
}

/** Express error-handling middleware that turns errors into JSON. */
export function jsonErrorHandler(err, req, res, _next) {
  const status = err.status ?? 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ error: err.error ?? (status < 500 ? 'bad_request' : 'server_error'), message: err.message });
}

/** Escape user-controlled text before putting it into HTML (prevents XSS). */
export function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/**
 * Headers every app in the lab sends.
 *  - Referrer-Policy: no-referrer stops the browser from leaking URLs (which can
 *    contain OAuth codes) to other sites via the Referer header.
 *  - X-Frame-Options: DENY stops other sites from framing our login pages
 *    (clickjacking).
 */
export function securityHeaders(req, res, next) {
  res.set('Referrer-Policy', 'no-referrer');
  res.set('X-Frame-Options', 'DENY');
  res.set('X-Content-Type-Options', 'nosniff');
  next();
}
