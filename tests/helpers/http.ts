/**
 * Low-level HTTP helper for functional tests.
 *
 * Sends requests directly to Caddy on port 80 using a custom Host header,
 * bypassing DNS so test domains don't need to be resolvable.
 */
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';

export interface HttpResponse {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

/** Make an HTTP request to Caddy (localhost:80) with a custom Host header. */
export function httpGet(domain: string, path = '/', extraHeaders: Record<string, string> = {}): Promise<HttpResponse> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: 80,
        path,
        method: 'GET',
        headers: { Host: domain, ...extraHeaders },
      },
      (res) => {
        let body = '';
        res.on('data', (chunk: Buffer) => { body += chunk.toString(); });
        res.on('end', () =>
          resolve({ status: res.statusCode!, headers: res.headers as HttpResponse['headers'], body })
        );
      }
    );
    req.on('error', reject);
    req.end();
  });
}

/**
 * Poll until the route responds with a status other than 502/503/504
 * (which Caddy returns while the config reload is in-flight or the
 * upstream hasn't been wired up yet).
 */
export async function waitForRoute(domain: string, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastStatus = 0;
  while (Date.now() < deadline) {
    try {
      const res = await httpGet(domain);
      lastStatus = res.status;
      if (res.status !== 502 && res.status !== 503 && res.status !== 504) return;
    } catch {
      // Connection refused — Caddy not ready yet
    }
    await new Promise(r => setTimeout(r, 500));
  }
  throw new Error(`Route for "${domain}" not ready after ${timeoutMs}ms (last status: ${lastStatus})`);
}

/**
 * Poll until the route returns a specific expected status code.
 * Useful for forward auth routes where you expect 302 (redirect to portal).
 */
export async function waitForStatus(domain: string, expectedStatus: number, timeoutMs = 20_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastStatus = 0;
  while (Date.now() < deadline) {
    try {
      const res = await httpGet(domain);
      lastStatus = res.status;
      if (res.status === expectedStatus) return;
    } catch {
      // Connection refused — not ready yet
    }
    await new Promise(r => setTimeout(r, 500));
  }
  throw new Error(`Route for "${domain}" did not return ${expectedStatus} after ${timeoutMs}ms (last status: ${lastStatus})`);
}

/**
 * Poll until the response body for a route contains the given substring.
 *
 * Needed for error-page tests: when the upstream is down the status stays 502
 * both before the config reload (default Caddy body) and after (custom body),
 * so waiting on status alone can't tell the config has applied — wait on the
 * body instead.
 */
export async function waitForBody(domain: string, substring: string, path = '/', timeoutMs = 25_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastStatus = 0;
  let lastBody = '';
  while (Date.now() < deadline) {
    try {
      const res = await httpGet(domain, path);
      lastStatus = res.status;
      lastBody = res.body;
      if (res.body.includes(substring)) return;
    } catch {
      // Connection refused — Caddy not ready yet
    }
    await new Promise(r => setTimeout(r, 500));
  }
  throw new Error(
    `Body for "${domain}${path}" never contained "${substring}" within ${timeoutMs}ms ` +
    `(last status: ${lastStatus}, body: ${JSON.stringify(lastBody.slice(0, 200))})`
  );
}

export interface WsHandshakeResult {
  /** First line of the HTTP response, e.g. "HTTP/1.1 101 Switching Protocols". */
  statusLine: string;
  /** Parsed numeric status code, or 0 if the response had no parseable HTTP status line. */
  statusCode: number;
  /** Lower-cased response headers. */
  headers: Record<string, string>;
  /** Raw response head (everything before the body), latin1-decoded. */
  raw: string;
}

/**
 * Perform a raw WebSocket upgrade handshake against Caddy (localhost:80) over a
 * plain TCP socket and return the parsed HTTP response head.
 *
 * Done at the socket level on purpose: issue #195's symptom was a corrupt
 * "HTTP/0.9" response — the upstream's body leaking out with no HTTP status
 * line because the WAF response wrapper broke the 101 connection hijack. A
 * normal HTTP client would just throw an opaque parse error; reading raw bytes
 * lets the test assert the handshake actually produced `101 Switching
 * Protocols` with the expected upgrade headers.
 */
export function wsHandshake(
  domain: string,
  path = '/echo',
  extraHeaders: Record<string, string> = {}
): Promise<WsHandshakeResult> {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const socket = net.connect(80, '127.0.0.1');
    let buf = Buffer.alloc(0);

    const finish = () => {
      const idx = buf.indexOf('\r\n\r\n');
      const head = idx === -1 ? buf.toString('latin1') : buf.subarray(0, idx).toString('latin1');
      const lines = head.split('\r\n');
      const statusLine = lines[0] ?? '';
      const match = statusLine.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/);
      const headers: Record<string, string> = {};
      for (const line of lines.slice(1)) {
        const ci = line.indexOf(':');
        if (ci > 0) headers[line.slice(0, ci).trim().toLowerCase()] = line.slice(ci + 1).trim();
      }
      socket.destroy();
      resolve({ statusLine, statusCode: match ? parseInt(match[1], 10) : 0, headers, raw: head });
    };

    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`WebSocket handshake to "${domain}${path}" timed out (raw: ${JSON.stringify(buf.toString('latin1').slice(0, 200))})`));
    }, 10_000);

    socket.on('connect', () => {
      socket.write(
        [
          `GET ${path} HTTP/1.1`,
          `Host: ${domain}`,
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Key: ${key}`,
          'Sec-WebSocket-Version: 13',
          ...Object.entries(extraHeaders).map(([k, v]) => `${k}: ${v}`),
          '',
          '',
        ].join('\r\n')
      );
    });

    socket.on('data', (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      // Once the full response head has arrived, the handshake outcome is known.
      if (buf.indexOf('\r\n\r\n') !== -1) {
        clearTimeout(timer);
        finish();
      }
    });

    // Server closed without a complete header block — the mangled-response case.
    socket.on('end', () => {
      clearTimeout(timer);
      finish();
    });

    socket.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

export interface WsEchoResult {
  /** Status code of the handshake response, or 0 without a parseable status line. */
  statusCode: number;
  /** Text of the first frame the server sent after the handshake, or null if none arrived. */
  message: string | null;
}

/**
 * Opens a WebSocket to Caddy (localhost:80), sends one text message and
 * returns the first text frame that comes back. Proves data flows over the
 * upgraded connection, not only that the handshake answered 101.
 */
export function wsEcho(domain: string, path: string, message: string): Promise<WsEchoResult> {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const socket = net.connect(80, '127.0.0.1');
    let buf = Buffer.alloc(0);
    let statusCode: number | null = null;
    let done = false;

    const finish = (result: WsEchoResult) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(result);
    };

    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`WebSocket echo on "${domain}${path}" timed out (status ${statusCode}, raw: ${JSON.stringify(buf.toString('latin1').slice(0, 200))})`));
    }, 10_000);

    const maskedTextFrame = (text: string) => {
      const payload = Buffer.from(text, 'utf8');
      if (payload.length > 125) throw new Error('wsEcho sends short messages only');
      const mask = crypto.randomBytes(4);
      const masked = Buffer.from(payload.map((byte, i) => byte ^ mask[i % 4]));
      return Buffer.concat([Buffer.from([0x81, 0x80 | payload.length]), mask, masked]);
    };

    socket.on('connect', () => {
      socket.write(
        [
          `GET ${path} HTTP/1.1`,
          `Host: ${domain}`,
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Key: ${key}`,
          'Sec-WebSocket-Version: 13',
          '',
          '',
        ].join('\r\n')
      );
    });

    socket.on('data', (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      if (statusCode === null) {
        const end = buf.indexOf('\r\n\r\n');
        if (end === -1) return;
        const match = buf.subarray(0, end).toString('latin1').match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/);
        statusCode = match ? parseInt(match[1], 10) : 0;
        buf = buf.subarray(end + 4);
        if (statusCode !== 101) return finish({ statusCode, message: null });
        socket.write(maskedTextFrame(message));
      }
      // Server frames are unmasked; read the first text frame (short or 16-bit length).
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0f;
        let length = buf[1] & 0x7f;
        let offset = 2;
        if (length === 126) {
          if (buf.length < 4) return;
          length = buf.readUInt16BE(2);
          offset = 4;
        } else if (length === 127) {
          return finish({ statusCode, message: null });
        }
        if (buf.length < offset + length) return;
        const payload = buf.subarray(offset, offset + length);
        buf = buf.subarray(offset + length);
        if (opcode === 0x1) return finish({ statusCode, message: payload.toString('utf8') });
        if (opcode === 0x8) return finish({ statusCode, message: null });
      }
    });

    socket.on('end', () => finish({ statusCode: statusCode ?? 0, message: null }));
    socket.on('error', (err) => {
      if (done) return;
      clearTimeout(timer);
      reject(err);
    });
  });
}
