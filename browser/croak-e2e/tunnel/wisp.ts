
import { TLS_IO_CAP } from "../tls.ts";
import { TunnelCore, type TunnelDesc } from "./common.ts";

export const WISP_CONNECT = 0x01 as const;
export const WISP_DATA = 0x02 as const;
export const WISP_CONTINUE = 0x03 as const;
export const WISP_CLOSE = 0x04 as const;
export const WISP_INFO = 0x05 as const;
export const WISP_STREAM_TCP = 0x01 as const;
export const WISP_CLOSE_VOLUNTARY = 0x02 as const;
export const WISP_MAJOR = 2 as const;
export const WISP_MINOR = 0 as const;

const wispTE = new TextEncoder();
const wispTD = new TextDecoder();

export type WispPacket = { type: number; streamId: number; payload: Uint8Array };

export function encodeWispPacket(type: number, streamId: number, payload: Uint8Array = new Uint8Array(0)): Uint8Array {
  if (!Number.isInteger(streamId) || streamId < 0 || streamId > 0xffffffff) {
    throw new RangeError("CroakE2E: invalid Wisp stream id");
  }
  const out = new Uint8Array(5 + payload.byteLength);
  out[0] = type;
  new DataView(out.buffer).setUint32(1, streamId, true);
  if (payload.byteLength) out.set(payload, 5);
  return out;
}

export function decodeWispPacket(data: Uint8Array): WispPacket {
  if (data.byteLength < 5) throw new RangeError("CroakE2E: truncated Wisp packet");
  const type = data[0];
  if (type < WISP_CONNECT || type > WISP_INFO) throw new RangeError(`CroakE2E: invalid Wisp packet type ${type}`);
  return {
    type,
    streamId: new DataView(data.buffer, data.byteOffset, 5).getUint32(1, true),
    payload: data.subarray(5),
  };
}

export function encodeWispInfo(major = WISP_MAJOR, minor = WISP_MINOR, extensions = new Uint8Array(0)): Uint8Array {
  const out = new Uint8Array(2 + extensions.byteLength);
  out[0] = major;
  out[1] = minor;
  if (extensions.byteLength) out.set(extensions, 2);
  return out;
}

export function encodeWispConnect(host: string, port: number): Uint8Array {
  const name = wispTE.encode(host);
  const out = new Uint8Array(3 + name.byteLength);
  out[0] = WISP_STREAM_TCP;
  new DataView(out.buffer).setUint16(1, port, true);
  out.set(name, 3);
  return out;
}

export function decodeWispConnect(payload: Uint8Array): { streamType: number; port: number; hostname: string } {
  if (payload.byteLength < 3) throw new RangeError("CroakE2E: truncated Wisp CONNECT payload");
  return {
    streamType: payload[0],
    port: new DataView(payload.buffer, payload.byteOffset, 3).getUint16(1, true),
    hostname: wispTD.decode(payload.subarray(3)),
  };
}

export function encodeWispContinue(remaining: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, remaining, true);
  return out;
}

export function decodeWispContinue(payload: Uint8Array): number {
  if (payload.byteLength < 4) throw new RangeError("CroakE2E: truncated Wisp CONTINUE payload");
  return new DataView(payload.buffer, payload.byteOffset, 4).getUint32(0, true);
}

export function encodeWispClose(reason: number): Uint8Array {
  return new Uint8Array([reason]);
}

export function decodeWispClose(payload: Uint8Array): number {
  if (payload.byteLength < 1) throw new RangeError("CroakE2E: truncated Wisp CLOSE payload");
  return payload[0];
}

export type WispTunnelIO = {
  sendPacket: (type: number, streamId: number, payload?: Uint8Array) => void;
  trySendPacket: (type: number, streamId: number, payload?: Uint8Array) => void;
};

export class WispTunnel extends TunnelCore {
  private readonly io: WispTunnelIO;
  private streamOpened = false;

  constructor(io: WispTunnelIO, id: number) {
    super(id, {
      sendData: (sid, payload) => io.sendPacket(WISP_DATA, sid, payload),
      sendClose: (sid, reason) => io.trySendPacket(WISP_CLOSE, sid, encodeWispClose(reason)),
    }, WISP_CLOSE_VOLUNTARY, "packets", TLS_IO_CAP, 0);
    this.io = io;
  }

  open(desc: TunnelDesc): void {
    this.io.sendPacket(WISP_CONNECT, this.id, encodeWispConnect(desc.host, desc.port));
    this.streamOpened = true;
    this.onEvent({ type: "opened" });
  }

  onPacket(p: WispPacket): void {
    switch (p.type) {
      case WISP_DATA:
        this.onEvent({ type: "data", payload: p.payload });
        break;
      case WISP_CONTINUE:
        if (!this.streamOpened) { this.streamOpened = true; this.onEvent({ type: "opened" }); }
        this.onEvent({ type: "credit", remaining: decodeWispContinue(p.payload), absolute: true });
        break;
      case WISP_CLOSE: {
        const reason = decodeWispClose(p.payload);
        if (reason >= 0x41) this.onEvent({ type: "error", error: new Error(`CroakE2E: Wisp stream closed (${reason})`) });
        else this.onEvent({ type: "end" });
        break;
      }
    }
  }
}
