/**
 * A tiny "browser" for tests: remembers cookies per host name (like a real
 * browser, cookies are NOT separated by port) and can follow redirects.
 */
export class TestBrowser {
  cookies = new Map(); // "hostname|name" -> value

  async request(url, { method = 'GET', headers = {}, json, form } = {}) {
    const target = new URL(url);
    const finalHeaders = { ...headers };
    const cookieHeader = [...this.cookies]
      .filter(([key]) => key.startsWith(`${target.hostname}|`))
      .map(([key, value]) => `${key.split('|')[1]}=${value}`)
      .join('; ');
    if (cookieHeader) finalHeaders.Cookie = cookieHeader;

    let body;
    if (json !== undefined) {
      finalHeaders['Content-Type'] = 'application/json';
      body = JSON.stringify(json);
    } else if (form !== undefined) {
      finalHeaders['Content-Type'] = 'application/x-www-form-urlencoded';
      body = new URLSearchParams(form).toString();
    }

    const res = await fetch(target, { method, headers: finalHeaders, body, redirect: 'manual' });
    for (const setCookie of res.headers.getSetCookie()) {
      const [pair] = setCookie.split(';');
      const index = pair.indexOf('=');
      const key = `${target.hostname}|${pair.slice(0, index)}`;
      const value = pair.slice(index + 1);
      if (!value || /expires=Thu, 01 Jan 1970/i.test(setCookie)) this.cookies.delete(key);
      else this.cookies.set(key, value);
    }
    return res;
  }

  /** Follow redirects (GET) until a non-redirect response. */
  async follow(url, options) {
    let res = await this.request(url, options);
    let current = url;
    for (let i = 0; i < 10 && res.status >= 300 && res.status < 400; i++) {
      current = new URL(res.headers.get('location'), current).href;
      res = await this.request(current);
    }
    return { res, url: current };
  }

  getCookie(hostname, name) {
    return this.cookies.get(`${hostname}|${name}`);
  }

  setCookie(hostname, name, value) {
    this.cookies.set(`${hostname}|${name}`, value);
  }
}

export function extractRequestId(html) {
  return html.match(/name="requestId" value="([^"]*)"/)?.[1];
}
