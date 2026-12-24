
export const Op = Object.freeze({
  HTTPOpen: 0x01,
  HTTPHead: 0x02,
  Data: 0x03,
  End: 0x04,
  WSOpen: 0x05,
  WSOpened: 0x06,
  WSClose: 0x07,
  Abort: 0x08,
  Error: 0x09,
  Credit: 0x0a,
  DataText: 0x0b,
});

export const MAX_CHUNK = 65536;
export const INITIAL_WINDOW = 4 * MAX_CHUNK;
export const CREDIT_STEP = MAX_CHUNK;
export const HEADER_BYTES = 5;

const te = new TextEncoder();
const td = new TextDecoder();

export function encodeFrame(op, id, payload = new Uint8Array(0)) {
  if (!Number.isInteger(id) || id < 0 || id > 0xffffffff) throw new RangeError(`CGT: invalid stream id ${id}`);
  if (payload.byteLength > MAX_CHUNK + 4096) throw new RangeError(`CGT: payload too large (${payload.byteLength})`);
  const out = Buffer.allocUnsafe(HEADER_BYTES + payload.byteLength);
  out[0] = op;
  out.writeUInt32BE(id, 1);
  Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength).copy(out, HEADER_BYTES);
  return out;
}

export function decodeFrame(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  if (buf.length < HEADER_BYTES) throw new RangeError("CGT: truncated frame header");
  return { op: buf[0], id: buf.readUInt32BE(1), payload: buf.subarray(HEADER_BYTES) };
}

export function encodeJSON(value) {
  return te.encode(JSON.stringify(value));
}

export function decodeJSON(payload) {
  return JSON.parse(td.decode(payload));
}

export function encodeCredit(credits) {
  const out = Buffer.allocUnsafe(4);
  out.writeUInt32BE(credits >>> 0, 0);
  return out;
}

export function decodeCredit(payload) {
  if (payload.byteLength !== 4) throw new RangeError("CGT: credit payload must be 4 bytes");
  return payload.readUInt32BE(0);
}
