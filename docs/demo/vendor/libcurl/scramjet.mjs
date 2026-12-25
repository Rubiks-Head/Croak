import Libcurl from "./index.mjs";

export default class ScramjetLibcurl {
  constructor(options) {
    this.inner = new Libcurl(options);
  }
  get ready() {
    return this.inner.ready;
  }
  init() {
    return this.inner.init();
  }
  async request(url, method, body, headers, signal) {
    const res = await this.inner.request(url, method, body, headers, signal);
    const pairs = [];
    for (const [name, value] of Object.entries(res.headers ?? {})) {
      for (const v of Array.isArray(value) ? value : [value]) pairs.push([name, v]);
    }
    return { ...res, headers: pairs };
  }
  connect(...args) {
    return this.inner.connect(...args);
  }
}
