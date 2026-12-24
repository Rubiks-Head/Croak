
export class CDP {
  constructor(wsUrl, { maxEvents = 100000 } = {}) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.seq = 0;
    this.pending = new Map();
    this.events = [];
    this.maxEvents = maxEvents;
    this.listeners = new Map();
    this.closed = false;
  }

  static async connectBrowser(port = 9555) {
    const v = await fetch(`http://127.0.0.1:${port}/json/version`).then((r) => r.json());
    const c = new CDP(v.webSocketDebuggerUrl);
    await c.open();
    c.browserVersion = v.Browser;
    return c;
  }

  static async listTargets(port = 9555) {
    return fetch(`http://127.0.0.1:${port}/json/list`).then((r) => r.json());
  }

  async open() {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve, { once: true });
      this.ws.addEventListener("error", (e) => reject(new Error("CDP ws error: " + JSON.stringify(e))), { once: true });
    });
    this.ws.addEventListener("message", (ev) => this._onMessage(ev.data));
    this.ws.addEventListener("close", () => { this.closed = true; });
  }

  close() {
    try { this.ws.close(); } catch {}
    this.closed = true;
  }

  _onMessage(raw) {
    let msg;
    try { msg = JSON.parse(raw); } catch { return; }
    if (msg.id !== undefined && this.pending.has(msg.id)) {
      const { resolve, reject } = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      if (msg.error) reject(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
      else resolve(msg.result);
      return;
    }
    if (msg.method) {
      const ev = { ...msg, at: Date.now() };
      if (this.events.length < this.maxEvents) this.events.push(ev);
      const fns = this.listeners.get(ev.method);
      if (fns) for (const fn of fns) { try { fn(ev); } catch {} }
    }
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
    return () => {
      const arr = this.listeners.get(method) || [];
      const i = arr.indexOf(fn);
      if (i >= 0) arr.splice(i, 1);
    };
  }

  send(method, params = {}, sessionId, timeout = 60000) {
    const id = ++this.seq;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    const p = new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error(`CDP timeout: ${method}`));
        }
      }, timeout);
    });
    this.ws.send(JSON.stringify(payload));
    return p;
  }

  async newPage(url = "about:blank", { userAgent } = {}) {
    const { targetId } = await this.send("Target.createTarget", { url });
    const { sessionId } = await this.send("Target.attachToTarget", { targetId, flatten: true });
    await this.send("Page.enable", {}, sessionId);
    await this.send("Runtime.enable", {}, sessionId);
    await this.send("Network.enable", {}, sessionId);
    await this.send("Log.enable", {}, sessionId);
    await this.send("Network.setCacheDisabled", { cacheDisabled: true }, sessionId).catch(() => {});
    if (userAgent) {
      await this.send("Network.setUserAgentOverride", { userAgent }, sessionId);
      await this.send("Emulation.setUserAgentOverride", { userAgent }, sessionId);
    }
    return { targetId, sessionId };
  }

  async evaluate(sessionId, expression, awaitPromise = true, timeout = 60000) {
    const r = await this.send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise,
      userGesture: true,
    }, sessionId, timeout);
    if (r.exceptionDetails) {
      const d = r.exceptionDetails;
      throw new Error("evaluate exception: " + (d.exception?.description || d.text));
    }
    return r.result?.value;
  }

  async navigate(sessionId, url, timeoutMs = 60000) {
    let loaded = false;
    const off = this.on("Page.loadEventFired", () => { loaded = true; });
    try {
      await this.send("Page.navigate", { url }, sessionId);
      const start = Date.now();
      while (!loaded && Date.now() - start < timeoutMs) {
        await new Promise((r) => setTimeout(r, 100));
      }
      return loaded;
    } finally { off(); }
  }

  async screenshot(sessionId, timeout = 60000) {
    const r = await this.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false }, sessionId, timeout);
    return r.data;
  }

  async focusSelector(sessionId, selector) {
    return this.evaluate(sessionId, `(() => {
      const e = document.querySelector(${JSON.stringify(selector)});
      if (!e) return false;
      e.focus();
      e.click && e.tagName !== 'INPUT' && e.click();
      return true;
    })()`);
  }

  async insertText(sessionId, text) {
    await this.send("Input.insertText", { text }, sessionId);
  }

  async typeText(sessionId, text) {

    for (const ch of text) {
      const code = `Key${ch.toUpperCase()}`;
      const vk = ch.toUpperCase().charCodeAt(0);
      await this.send("Input.dispatchKeyEvent", {
        type: "keyDown", text: ch, unmodifiedText: ch, key: ch,
        code: /[a-zA-Z0-9]/.test(ch) ? code : undefined,
        windowsVirtualKeyCode: /[a-zA-Z0-9]/.test(ch) ? vk : 0,
        nativeVirtualKeyCode: /[a-zA-Z0-9]/.test(ch) ? vk : 0,
      }, sessionId);
      await this.send("Input.dispatchKeyEvent", {
        type: "keyUp", key: ch,
        code: /[a-zA-Z0-9]/.test(ch) ? code : undefined,
        windowsVirtualKeyCode: /[a-zA-Z0-9]/.test(ch) ? vk : 0,
      }, sessionId);
    }
  }

  async clickSelector(sessionId, selector) {
    const geo = await this.evaluate(sessionId, `(() => {
      const e = document.querySelector(${JSON.stringify(selector)});
      if (!e) return null;
      const r = e.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) return null;
      return { x: r.x + r.width / 2, y: r.y + r.height / 2, w: r.width, h: r.height };
    })()`);
    if (!geo) return false;
    await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: geo.x, y: geo.y }, sessionId);
    await this.send("Input.dispatchMouseEvent", { type: "mousePressed", x: geo.x, y: geo.y, button: "left", buttons: 1, clickCount: 1 }, sessionId);
    await new Promise((r) => setTimeout(r, 80));
    await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: geo.x, y: geo.y, button: "left", buttons: 0, clickCount: 1 }, sessionId);
    return true;
  }

  async clickText(sessionId, text, { exact = false, tags } = {}) {
    const sel = tags || "button,input[type=submit],a[role=button],div[role=button],span[role=button]";
    const geo = await this.evaluate(sessionId, `(() => {
      const needle = ${JSON.stringify(text)}.toLowerCase();
      const els = [...document.querySelectorAll(${JSON.stringify(sel)})];
      const el = els.find(e => {
        const t = (e.innerText || e.value || e.getAttribute('aria-label') || '').trim().toLowerCase();
        return ${exact ? "t === needle" : "t.includes(needle)"};
      });
      if (!el) return null;
      const r = el.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) return null;
      return { x: r.x + r.width / 2, y: r.y + r.height / 2,
               text: (el.innerText || el.value || '').trim().slice(0, 120),
               tag: el.tagName, cls: String(el.className).slice(0, 120) };
    })()`);
    if (!geo) return null;
    await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: geo.x, y: geo.y }, sessionId);
    await this.send("Input.dispatchMouseEvent", { type: "mousePressed", x: geo.x, y: geo.y, button: "left", buttons: 1, clickCount: 1 }, sessionId);
    await new Promise((r) => setTimeout(r, 80));
    await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: geo.x, y: geo.y, button: "left", buttons: 0, clickCount: 1 }, sessionId);
    return geo;
  }
}

export function collectEvidence(cdp, sessionId) {
  const requests = new Map();
  const console = [];
  const ws = { created: [], framesSent: [], framesReceived: [], handshakes: [] };

  for (const ev of cdp.events) {
    if (sessionId && ev.sessionId && ev.sessionId !== sessionId) continue;
    const p = ev.params || {};
    switch (ev.method) {
      case "Network.requestWillBeSent":
        requests.set(p.requestId, {
          id: p.requestId, url: p.request.url, method: p.request.method,
          postData: (p.request.postData || "").slice(0, 4000),
          headers: p.request.headers, type: p.type, timestamp: p.timestamp,
        });
        break;
      case "Network.responseReceived": {
        const r = requests.get(p.requestId);
        if (r) { r.status = p.response.status; r.responseHeaders = p.response.headers; }
        break;
      }
      case "Network.loadingFailed": {
        const r = requests.get(p.requestId);
        if (r) r.failed = p.errorText;
        break;
      }
      case "Runtime.consoleAPICalled":
        console.push({
          type: p.type,
          text: (p.args || []).map((a) => a.value ?? a.description ?? a.unserializableValue).join(" "),
          timestamp: p.timestamp,
        });
        break;
      case "Runtime.exceptionThrown":
        console.push({ type: "exception", text: p.exceptionDetails?.exception?.description || p.exceptionDetails?.text || "" });
        break;
      case "Log.entryAdded":
        console.push({ type: "log:" + p.entry.level, text: p.entry.text, url: p.entry.url });
        break;
      case "Network.webSocketCreated":
        ws.created.push({ url: p.url, requestId: p.requestId });
        break;
      case "Network.webSocketWillSendHandshakeRequest":
        ws.handshakes.push({ requestId: p.requestId, url: (p.request && p.request.url) || "" });
        break;
      case "Network.webSocketFrameSent":
        ws.framesSent.push(frame(p));
        break;
      case "Network.webSocketFrameReceived":
        ws.framesReceived.push(frame(p));
        break;
    }
  }
  return { requests: [...requests.values()], console, ws };
}

function frame(p) {
  return {
    requestId: p.requestId,
    timestamp: p.timestamp,
    opcode: p.response?.opcode,
    masked: p.response?.masked,
    payloadLength: typeof p.response?.payloadData === "string" ? p.response.payloadData.length : 0,
    payloadData: String(p.response?.payloadData || "").slice(0, 20000),
  };
}

export function auditNetwork(evidence, hostOrigin) {
  const allowed = [];
  const forbidden = [];
  for (const r of evidence.requests) {
    let u;
    try { u = new URL(r.url); } catch { u = null; }

    const isObjectURL = /^(data|blob|about):/i.test(r.url);
    const isHost = u && u.origin === hostOrigin;
    const isWs = /^wss?:\/\//i.test(r.url);
    let cls;
    if (isObjectURL) cls = "object-url";
    else if (isWs) cls = "ws";
    else if (isHost && /^\/p\//.test(u.pathname)) cls = "proxy-route";
    else if (isHost && /^\/Rain\.(wasm\.js|toml|txt)$/.test(u.pathname)) cls = "static-artifact";
    else if (isHost && u.pathname === "/favicon.ico") cls = "browser-favicon";
    else if (isHost && u.pathname === "/") cls = "host-root";
    else cls = "other";
    const rec = { url: r.url.slice(0, 300), method: r.method, status: r.status, cls };

    if (cls !== "object-url" && (cls === "other" || !isHost)) forbidden.push(rec);
    else allowed.push(rec);
  }
  const origins = new Set();
  for (const r of evidence.requests) {
    if (/^(data|blob|about):/i.test(r.url)) continue;
    try { origins.add(new URL(r.url).origin); } catch {}
  }
  return { allowed, forbidden, origins: [...origins], wsUrls: evidence.ws.created.map((w) => w.url) };
}
