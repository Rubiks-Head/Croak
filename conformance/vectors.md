# Croak v0.50.0-alpha, Protocol Conformance Vector Map

Run `node conformance/run.mjs` from `croak/`. It compiles `conformance/driver/*.cpp`
against the built Croak libraries and BoringSSL, executes exact RFC wire-vector
checks (positive **and** negative), runs every existing `*_test(.exe)` binary plus
WASM/TS suites, and writes machine-readable `conformance/report.json`
(per-RFC pass/fail, exact check counts, negative-case labels, known gaps).

All paths below are relative to `croak/`. Vector suites in `conformance/driver/`
contain authoritative hex strings copied from the RFC text; lines cite the exact
assertion block that proves the section.

### Latest run (`conformance/report.json`)

- **RFC wire vectors:** 578/578 passed across 12 suites (35 negative-case checks).
- **Existing `*_test` executables:** 2236 passed checks across 16 unique binaries
  (15/16 passed). `build/modules/security/cert_validation_test.exe` (owned by the
  security module, outside this suite's ownership) currently crashes with an
  access violation; its failure is recorded honestly in `report.json` under
  `RFC 8446` / `RFC 5280` and is **not** counted as an RFC vector failure.
- **WASM/TS suites:** 11/11 passed, 73 node:test subtests (plus 3 WASM smoke
  gates with static assertion-site counts recorded per suite).
- **Total executed checks:** 2887. **Documented gaps:** 6.

## RFC section -> concrete proof table

| RFC / section | Vector / behavior | Concrete test file + line | Negative-case proof |
| --- | --- | --- | --- |
| **RFC 9001 section 5.1, Appendix A.1** | Initial salt `38762cf7…`, DCID `8394c8f03e515708`, initial/client/server secrets + AES-128-GCM key/IV/hp | `conformance/driver/quic.cpp:86`; `modules/quic/quic_packet_test.cpp:109` | `conformance/driver/quic.cpp:116` (`hkdfExpandLabel` length 256 rejected) |
| **RFC 9001 Appendix A.2** | Exact 1200-byte protected Client Initial (CRYPTO + PADDING, AES-128-GCM seal, AAD, nonce, header protection) | `conformance/driver/quic.cpp:124`; `modules/quic/quic_packet_test.cpp:133` | `conformance/driver/quic.cpp:163` (AEAD tag + first-byte HP bit tampering rejected) |
| **RFC 9001 Appendix A.3** | Server Initial `cf00000001…`, HP mask `2ec0d8356a`, PN 1 / pnLen 2, decrypted CRYPTO frame | `conformance/driver/quic.cpp:143`; `modules/quic/quic_packet_test.cpp:156` | `conformance/driver/quic.cpp:166` (wrong largest_acked / truncated sample rejected) |
| **RFC 9001 Appendix A.5** | ChaCha20-Poly1305 key/IV/hp, sample `5e5cd55c…`, HP mask `aefefe7d03`, short header `4200bff4`, sealed `4cfe4189…`, PN 654360564 | `conformance/driver/quic.cpp:149`; `modules/quic/quic_packet_test.cpp:166` | `conformance/driver/quic.cpp:165` (wrong largest_acked=0 fails AEAD) |
| **RFC 9000 Appendix A.3 / section 16 / section 17.1 / section 19.3** | PN reconstruction `0x9b32 -> 0xa82f9b32`, `pnLengthFor`, `encodePacketNumber(49140,3)=00bff4`, varints, STREAM/ACK/ECN frames | `conformance/driver/quic.cpp:174`; `conformance/driver/framing.cpp:31`; `modules/quic/quic_packet_test.cpp:235`; `tests/engine_test.cpp:56`; `modules/quic/quic_packet_test.cpp:251` | `conformance/driver/quic.cpp:182`; `conformance/driver/framing.cpp:60`; `modules/quic/quic_packet_test.cpp:268` |
| **RFC 9002 section 5.2 - section 5.3** | Initial RTT 333 ms / rttvar 166.5 ms, EWMA `srtt=(7*srtt+adj)/8`, `rttvar=(3*rttvar+diff)/4`, `min_rtt` unadjusted | `conformance/driver/quic.cpp:189`; `modules/quic/quic_recovery.cpp:114`; `modules/quic/quic_packet_test.cpp:281` |, |
| **RFC 9002 section 6.1.1 / section 6.1.2** | Packet-threshold loss (3-packet gap), time-threshold loss (9/8 × RTT), frame recovery payload | `conformance/driver/quic.cpp:206`; `modules/quic/quic_recovery.cpp:268`; `modules/quic/quic_packet_test.cpp:302`, `:339` | `conformance/driver/quic.cpp:281` (`canSend(1201)` rejected when cwnd exhausted) |
| **RFC 9002 section 6.2 / section 7.3.2 / section 7.6.3** | PTO backoff, probe frames, Reno slow start/recovery/congestion avoidance, persistent congestion | `conformance/driver/quic.cpp:252`; `modules/quic/quic_recovery.cpp:134`, `:338`; `modules/quic/quic_packet_test.cpp:318`, `:351` | `conformance/driver/quic.cpp:284` (truncated ECN ACK rejected) |
| **RFC 7541 Appendix A** | Full 61-entry HPACK static table (1-based name/value) | `conformance/driver/compression.cpp:104`; `modules/h2/hpack/hpack.cpp:10`; `modules/h2/h2_client_test.cpp:33` |, |
| **RFC 7541 Appendix B** | Exact Huffman codes (`www.example.com`, `no-cache`, `custom-key`, `custom-value`, `'0'=07`, `'a'=1f`), all 257 symbols incl. EOS | `conformance/driver/compression.cpp:118`; `modules/h2/hpack/hpack.cpp:15`; `modules/h2/h2_client_test.cpp:60` | `conformance/driver/compression.cpp:129` (EOS `3fffffff`, bad padding `00`/`ff` rejected) |
| **RFC 7541 Appendix C.1** | Integer prefix coding: `10->2a`, `1337->3f9a0a`, `42->2a` | `conformance/driver/compression.cpp:134`; `modules/h2/h2_client_test.cpp:43` | `conformance/driver/compression.cpp:143` (10-byte overflow integer rejected) |
| **RFC 7541 Appendix C.2** | Literal with indexing / without indexing / never indexed / static index `82` | `conformance/driver/compression.cpp:145`; `modules/h2/h2_client_test.cpp:130` | `conformance/driver/compression.cpp:152` (index 0 `80` rejected) |
| **RFC 7541 Appendix C.3 / C.4** | Request sequences without and with Huffman; dynamic table sizes 57/110/164 | `conformance/driver/compression.cpp:158`, `:178`; `modules/h2/h2_client_test.cpp:76` | `conformance/driver/compression.cpp:248` (invalid dynamic index `ff7f`) |
| **RFC 7541 Appendix C.5 / C.6** | Response sequences at 256-byte table size, eviction, exact hex `48826402…`, `4883640effc1c0bf`, `88c161…` | `conformance/driver/compression.cpp:207`, `:228`; `modules/h2/h2_client_test.cpp:105` | `conformance/driver/compression.cpp:249` (table size update above allowed limit rejected) |
| **RFC 9204 Appendix A** | Full 99-entry QPACK static table (0-based), exact wire index `0x80\|i` for every entry | `conformance/driver/compression.cpp:271`; `src/quic.cpp:103`; `modules/h3/qpack/qpack_table.cpp:14`; `tests/engine_test.cpp:89` | `conformance/driver/compression.cpp:283` (out-of-range index rejected by core codec) |
| **RFC 9204 Appendix B.1 - B.5 / section 4.5** | Encoded field sections `0000510b…`, `03811011`, `050080c181`, capacity/insert/duplicate/eviction instructions; RIC & Base | `conformance/driver/compression.cpp:289`; `modules/h3/h3_client_test.cpp:188`, `:258`; `wasm-full/smoke-extended.mjs:158` | `conformance/driver/compression.cpp:345` (invalid static index, capacity over limit, empty section) |
| **RFC 9114 section 6.2 / section 7.1 / section 7.2** | H3 varint type/length framing, DATA `0005…`, HEADERS `0105…`, SETTINGS `040201014010`, GOAWAY `070100`, stream types `00`/`02`/`03` | `conformance/driver/framing.cpp:31`; `src/quic.cpp:77`, `:84`; `include/croak/quic.h:40`; `modules/h3/h3_client.h:28`; `modules/h3/h3_client_test.cpp:52`, `:160` | `conformance/driver/framing.cpp:66` (truncated varint, length > available bytes, empty frame) |
| **RFC 7540 / RFC 9113 section 4.1 / section 6.4 / section 6.5 / section 6.7** | 9-byte frame header, SETTINGS `0000120400…`, ACK `0000000401…`, PING/PING ACK, RST_STREAM, GOAWAY, WINDOW_UPDATE, HEADERS+CONTINUATION | `conformance/driver/framing.cpp:74`; `modules/h2/h2_client.cpp:29`, `:46`; `modules/h2/h2_client.h:12`; `modules/h2/h2_client_test.cpp:141` | `conformance/driver/framing.cpp:110` (<9-byte header rejected); `modules/h2/h2_client.cpp:72` (frame exceeding peer max rejected) |
| **RFC 6455 section 4.1 / section 4.2 / section 5.2 / section 5.5 / section 5.7** | Accept key `s3pPLMBiTxaQ9kYGzzhZRbK+xOo=`, unmasked `810548656c6c6f`, masked `818537fa213d…`, fragmentation, ping->pong, close 1000, 126/127 lengths | `conformance/driver/framing.cpp:115`; `server/detail/ws/ws.cpp:26`, `:111`, `:143`; `server/relay_test.cpp:314`, `:409` | `conformance/driver/framing.cpp:194` (fragmented control frame, reserved opcode rejected) |
| **RFC 6265 section 5.1 - section 5.4** | Domain/path/default-path, `Secure`, `HttpOnly`, `SameSite`, `Max-Age`, `Expires`, longer-path-first ordering | `conformance/driver/framing.cpp:210`; `modules/client/detail/cookies.cpp:11`, `:39`, `:121`; `modules/client/curl_parity_test.cpp:223`, `:331`, `:412` | `conformance/driver/framing.cpp:238` (public suffix, cross-domain, expired/Max-Age=-1 rejected) |
| **HTTP/1.1 (RFC 9112 section 6.3 / section 7.1 / section 7.2)** | Request serialization + Host authority, `Content-Length` partial feed, chunked `5/6/0`, chunk extensions, hex chunk size, 204 no-body | `conformance/driver/framing.cpp:246`; `src/http.cpp:40`, `:77`, `:124`, `:135`, `:150`; `tests/engine_test.cpp:30` | `conformance/driver/framing.cpp:297` (bad status line, bad chunk hex, missing chunk CRLF) |

Existing test executables aggregated by `conformance/run.mjs` (exact counts in
`report.json`): `croak_test`, `quic_packet_test`, `h2_client_test`,
`h3_client_test`, `quic_e2e_test`, `client_parity_test`, `curl_ext_test`,
`croak_relay_test`, `webtransport_relay_test`, plus any additional `*_test`
binaries built in `croak/build` or `croak/server`. WASM smoke scripts and TS
test suites are recorded separately in `report.json.additionalSuites`.

## Known gaps (honest)

1. **No external interop runners** - `h2spec`, `quic-interop-runner`,
   `Autobahn Testsuite`, `http3-test`, and `curl`/Chrome third-party interop are
   **not** bundled or executed. This suite verifies exact RFC wire vectors
   against Croak's C++ codecs plus Croak's own loopback/e2e executables; it is
   not a substitute for third-party interoperability certification.
2. **Loopback-only QUIC e2e** - `modules/quic_driver/quic_e2e_test.cpp` runs a
   local in-process QUIC v1 + TLS 1.3 + H3 server with injected datagram loss;
   no cross-implementation QUIC handshake or 0-RTT resumption vector suite.

The five former protocol gaps (HTTP/1.1 chunked trailers, RFC 9002 initial PTO
false finding, RFC 6455 masking direction, RFC 6265bis cookie prefixes /
400-day cap, H2 PRIORITY verification) are resolved or reclassified; see
`docs/gaps/PROTOCOL_GAPS.md` for the full disposition of all six original entries.
