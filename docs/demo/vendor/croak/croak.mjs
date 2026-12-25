import { Croak } from "./croak.wasm.js";

export { Croak };

export default class BareCroak {
  constructor(options) {
    this.croak = new Croak(options);
  }
  init() {
    return this.croak.init();
  }
  request(url, method, body, headers, signal) {
    const pairs = Array.isArray(headers) ? headers : Object.entries(headers ?? {});
    return this.croak.request(new URL(url), method, body, pairs, signal);
  }
}
