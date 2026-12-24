
export type WasmPtr = number;
export type U32 = number;
export type I32 = number;
export type U64 = bigint;

export type CStringPtr = WasmPtr;

export type CroakAbiVersion = 0x00010000;

export type CroakQuicCipher = 0 | 1;

export type CroakQuicPacketType = 0 | 1 | 2 | 4;

export type CroakQuicInitialKeysOffsets = {
  readonly clientKey: 0;
  readonly clientIv: 16;
  readonly clientHp: 28;
  readonly serverKey: 44;
  readonly serverIv: 60;
  readonly serverHp: 72;
  readonly byteLength: 88;
};

export interface CroakQuicInitialKeys {
  readonly clientKey: Uint8Array;
  readonly clientIv: Uint8Array;
  readonly clientHp: Uint8Array;
  readonly serverKey: Uint8Array;
  readonly serverIv: Uint8Array;
  readonly serverHp: Uint8Array;
}

export type CroakQuicOpenInfoOffsets = {
  readonly pn: 0;
  readonly pnLen: 8;
  readonly headerLen: 9;
  readonly type: 13;
  readonly dcidLen: 14;
  readonly scidLen: 15;
  readonly dcid: 16;
  readonly scid: 36;
  readonly byteLength: 56;
};

export interface CroakQuicOpenInfo {
  readonly pn: bigint;
  readonly pnLen: number;
  readonly headerLen: number;
  readonly type: number;
  readonly dcidLen: number;
  readonly scidLen: number;
  readonly dcid: Uint8Array;
  readonly scid: Uint8Array;
}

export type CroakClientHelloInfoOffsets = {
  readonly totalLen: 0;
  readonly sniOffset: 1;
  readonly sniLen: 2;
  readonly alpnCount: 3;
  readonly alpnPairs: 4;
  readonly slots: 16;
};

export interface CroakClientHelloInfo {
  readonly totalLen: number;
  readonly sniOffset: number;
  readonly sniLen: number;
  readonly alpnCount: number;

  readonly alpn: readonly (readonly [offset: number, length: number])[];
}

export type CroakAllocStatsOffsets = {
  readonly used: 0;
  readonly free: 1;
  readonly brk: 2;
  readonly capacity: 3;
  readonly slots: 4;
};

export interface CroakAllocStats {
  readonly used: number;
  readonly free: number;
  readonly brk: number;
  readonly capacity: number;
}

export type CroakQpackHeaderField = readonly [name: string, value: string];

export type CroakQpackDecodedOutput = {
  readonly byteLength: number;
  readonly fields: readonly CroakQpackHeaderField[];
};

export interface CroakCoreExports {
  memory: WebAssembly.Memory;

  croak_version: () => U32;

  croak_quic_varint: (value: U64, out: WasmPtr, cap: U32) => U32;

  croak_h3_frame: (type: U64, payload: WasmPtr, len: U32, out: WasmPtr, cap: U32) => U32;

  croak_qpack_request: (
    method: CStringPtr,
    scheme: CStringPtr,
    authority: CStringPtr,
    path: CStringPtr,
    out: WasmPtr,
    cap: U32,
  ) => U32;

  croak_mux_open: () => U64;

  croak_mux_close: (id: U64) => I32;

  croak_mux_take_credit: (id: U64, want: U64) => U64;

  croak_mux_grant_credit: (id: U64, bytes: U64) => I32;
}

export interface CroakFullExports {
  memory: WebAssembly.Memory;

  croak_alloc_stats: (out: WasmPtr, cap: U32) => U32;

  croak_version: () => U32;

  croak_tls_ctx_new: () => U32;

  croak_tls_ctx_free: (handle: U32) => void;

  croak_tls_client_hello: (
    handle: U32,
    host: CStringPtr,
    alpn: CStringPtr,
    out: WasmPtr,
    cap: U32,
  ) => U32;

  croak_tls_client_hello_with_sni: (
    handle: U32,
    host: CStringPtr,
    alpn: CStringPtr,
    out: WasmPtr,
    cap: U32,
    info: WasmPtr,
    infoCap: U32,
  ) => U32;

  croak_tls_last_error: (handle: U32, out: WasmPtr, cap: U32) => U32;

  croak_tls_ctx_set_ca: (ctx: U32, ptr: WasmPtr, len: U32) => U32;

  croak_tls_ctx_set_verify: (ctx: U32, mode: U32) => U32;

  croak_tls_conn_new: (
    ctx: U32,
    hostPtr: WasmPtr,
    hostLen: U32,
    alpnPtr: WasmPtr,
    alpnLen: U32,
  ) => U32;

  croak_tls_conn_free: (conn: U32) => void;

  croak_tls_conn_in: (conn: U32, ptr: WasmPtr, len: U32) => U32;

  croak_tls_conn_out: (conn: U32, outPtr: WasmPtr, cap: U32) => U32;

  croak_tls_conn_step: (conn: U32) => I32;

  croak_tls_conn_write: (conn: U32, ptr: WasmPtr, len: U32) => I32;

  croak_tls_conn_read: (conn: U32, outPtr: WasmPtr, cap: U32) => I32;

  croak_tls_conn_error: (conn: U32, outPtr: WasmPtr, cap: U32) => U32;

  croak_tls_conn_peer_spki: (conn: U32, outPtr: WasmPtr, cap: U32) => U32;

  croak_scratch_alloc: (n: U32) => WasmPtr;

  croak_scratch_free: (ptr: WasmPtr) => void;

  croak_quic_initial_keys: (dcid: WasmPtr, dcidLen: U32, out: WasmPtr, cap: U32) => U32;

  croak_quic_build_header: (
    type: U32,
    dcid: WasmPtr,
    dcidLen: U32,
    scid: WasmPtr,
    scidLen: U32,
    token: WasmPtr,
    tokenLen: U32,
    pn: U64,
    pnLen: U32,
    payloadLen: U32,
    pnOffsetOut: WasmPtr,
    out: WasmPtr,
    cap: U32,
  ) => U32;

  croak_quic_seal: (
    cipher: U32,
    key: WasmPtr,
    iv: WasmPtr,
    hp: WasmPtr,
    header: WasmPtr,
    headerLen: U32,
    pnOffset: U32,
    pnLen: U32,
    pn: U64,
    plaintext: WasmPtr,
    plaintextLen: U32,
    out: WasmPtr,
    cap: U32,
  ) => U32;

  croak_quic_open: (
    cipher: U32,
    key: WasmPtr,
    iv: WasmPtr,
    hp: WasmPtr,
    packet: WasmPtr,
    packetLen: U32,
    largestAcked: U64,
    shortDcidLen: U32,
    info: WasmPtr,
    infoCap: U32,
    plaintext: WasmPtr,
    plainCap: U32,
  ) => U32;

  croak_qpack_decoder_new: (maxTableCapacity: U32) => U32;

  croak_qpack_decoder_free: (handle: U32) => void;

  croak_qpack_encoder_stream: (handle: U32, data: WasmPtr, len: U32) => I32;

  croak_qpack_decode: (
    handle: U32,
    block: WasmPtr,
    blockLen: U32,
    out: WasmPtr,
    cap: U32,
  ) => U32;

  croak_quic_varint: (value: U64, out: WasmPtr, cap: U32) => U32;

  croak_h3_frame: (type: U64, payload: WasmPtr, len: U32, out: WasmPtr, cap: U32) => U32;

  croak_qpack_request: (
    method: CStringPtr,
    scheme: CStringPtr,
    authority: CStringPtr,
    path: CStringPtr,
    out: WasmPtr,
    cap: U32,
  ) => U32;

  croak_mux_open: () => U64;

  croak_mux_close: (id: U64) => I32;

  croak_mux_take_credit: (id: U64, want: U64) => U64;

  croak_mux_grant_credit: (id: U64, bytes: U64) => I32;
}

export type CroakExports = CroakCoreExports;

export interface CroakWasiSnapshotPreview1 {

  random_get: (ptr: WasmPtr, len: U32) => U32;

  clock_time_get: (clockId: U32, precision: U64, outPtr: WasmPtr) => U32;
}

export interface CroakWasiImports {
  wasi_snapshot_preview1: CroakWasiSnapshotPreview1;
}
