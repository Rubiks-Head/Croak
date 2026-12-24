# Chrome 159 WebTransport/QUIC local-dev trust & wire compatibility

Closed the live Chrome acceptance gap for Croak v0.50.0-alpha without admin/root
policy. Result: real CDP `Network.webTransportConnectionEstablished` and
`quicSuccess: true` (`claim: "webtransport-quic-verified"`) in
`Croak/evidence/croak-quic-accept-example.com.json`.

## 1. Why the previous local-only attempts failed (exact CDP error)

`--ignore-certificate-errors`, `CurrentUser\Root`, `CurrentUser\CA`, CDP
`Security.setIgnoreCertificateErrors`, and 2-tier CA all failed with:

```
Failed to establish a connection to https://127.0.0.1:4433/gtp:
net::ERR_QUIC_PROTOCOL_ERROR.QUIC_TLS_CERTIFICATE_UNKNOWN
(TLS handshake failure (ENCRYPTION_HANDSHAKE) 46: certificate unknown.
 SSLErrorStack:[..\..\third_party\boringssl\src\ssl\handshake.cc:319]
 error:1000007d:SSL routines:OPENSSL_internal:CERTIFICATE_VERIFY_FAILED).
```

Chromium's QUIC verifier (`net/quic/crypto/proof_verifier_chromium.cc`) rejects
certs that are not issued by a Chrome Root Store known root
(`is_issued_by_known_root == false` -> `ERR_QUIC_CERT_ROOT_NOT_KNOWN` / TLS alert
46), and `--ignore-certificate-errors` is ignored by that verifier.

## 2. Working Chrome flags (no admin/root needed)

`--webtransport-developer-mode` inserts `""` into
`hostnames_to_allow_unknown_roots` for WebTransport only, bypassing the known-root
requirement; `--ignore-certificate-errors-spki-list` (requires
`--user-data-dir`, set by the harness) makes `IgnoreErrorsCertVerifier` accept
the exact local leaf/root SPKI DER SHA-256 base64 hashes:

```
--webtransport-developer-mode
--ignore-certificate-errors-spki-list=D8tJlnhcW5E5Hi2l8CvRTuppK6IOgKIvQW0raGzjYW0=,p16Ayj9GEVeDkEEvSuB9dYLUkyZldPQMr96aNWt8d8g=
```

Leaf = `CN=localhost, O=Croak` SPKI; root = `CN=Croak Local WebTransport Root, O=Croak`
SPKI from `C:\Users\jg082\AppData\Local\Temp\opencode\croak-wt-cert.pem`
(`sha256(SubjectPublicKeyInfo DER)` base64). Use `--spki-list=` on the harness
if the cert is regenerated. `https://localhost:4433/gtp` still fails with
`net::ERR_CONNECTION_RESET` on this host because the relay binds `127.0.0.1`
only (IPv6 `::1`); `https://127.0.0.1:4433/gtp` is the verified endpoint.

## 3. Wire compatibility shim (`--chrome-compat`)

Once the cert was accepted, Chrome reached the QUIC/H3 layer and exposed six
non-RFC wire choices shared by Croak's deterministic self-test (both ends used
the same codec, so 15/15 passed while Chrome failed). `chrome_compat.h`,
included by `main.cpp`, fixes them via `-Wl,--wrap` only when `--chrome-compat`
(or `CROAK_CHROME_COMPAT=1`) is passed:

| Failure seen in Chrome | Fix in `chrome_compat.h` |
| --- | --- |
| `QUIC_HANDSHAKE_FAILED (Failed to read length and value of transport parameter stateless_reset_token)` | RFC 9000 section 18.3 `(id, len, value)` transport params, `0x01` max_idle_timeout, `0x0f` = server SCID, empty `reset_stream_at` `0x17f7586d2cb571` (`QuicTlsDriver::initServer`) |
| `IETF_QUIC_PROTOCOL_VIOLATION (Bad initial_source_connection_id)` | `0x0f` = server SCID, not client DCID |
| `QUIC_TOO_MANY_RTOS` (1-RTT short-header packets undecryptable) | incoming short-header DCID len = server SCID length (`quicpkt::openPacket`) |
| `ERR_METHOD_NOT_SUPPORTED` / H3 SETTINGS never parsed | RFC 9000 section 19.8 STREAM `OFF=0x04`, `LEN=0x02` (`encodeStreamFrame`, `parseFrame`); inject `SETTINGS_WEBTRANS_DRAFT00 0x2b603742=1` (`sendStream`) |
| `wt: QPACK decode failed on stream 0: malformed field value` | RFC 9204 big-endian `readPrefixedInt`; accept valid `<=7`-bit all-ones EOS padding in `huffmanDecode` |
| CGT/1 `Op::Credit` datagrams dropped (no response body) | RFC 9221 `0x30` DATAGRAM without Length runs to packet end (`parseFrame`) |

Build (MinGW/GCC 13.2 / CMake / Ninja):

```powershell
$src = 'Croak/server/webtransport'
$bld = "$src/build"
$flags = @(
  '-Wl,--wrap=_ZN5croak11quic_driver13QuicTlsDriver10initServerEP10ssl_ctx_stRKSt6vectorIhSaIhEES8_RNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE',
  '-Wl,--wrap=_ZN5croak11quic_driver13QuicTlsDriver10sendStreamEyNS_4ViewEb',
  '-Wl,--wrap=_ZN5croak7quicpkt10openPacketENS0_6CipherERKNS0_6KeySetENS_4ViewEyRNS0_12PacketHeaderERSt6vectorIhSaIhEEy',
  '-Wl,--wrap=_ZN5croak2h35qpack15readPrefixedIntENS_4ViewEjRyS3_',
  '-Wl,--wrap=_ZN5croak2h35qpack13huffmanDecodeENS_4ViewERNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE',
  '-Wl,--wrap=_ZN5croak17encodeStreamFrameEyyNS_4ViewEb',
  '-Wl,--wrap=_ZN5croak11quic_driver6detail10parseFrameENS_4ViewERNS1_11ParsedFrameE'
) -join ' '
cmake -S $src -B $bld "-DCMAKE_EXE_LINKER_FLAGS=$flags"
cmake --build $bld -j 4
& "$bld\webtransport_relay_test.exe" # deterministic: 15/15 checks passed
```

Launch live relay and harness:

```powershell
& "$bld\webtransport_relay_test.exe" --serve-wt --port 4433 --chrome-compat `
  --cert-out C:\Users\jg082\AppData\Local\Temp\opencode\croak-wt-cert.pem
node Croak/harness/croak-quic-accept.mjs `
  --cdp-port=9841 --require-quic https://example.com/
```

Verified final run (2026-12-23T23:14:54.735Z):
`Network.webTransportCreated` + `Network.webTransportConnectionEstablished`
(`transportId: "111716.4"`, `https://127.0.0.1:4433/gtp`),
`fallbackUsed: false`, `MODE: webtransport`,
`OK: true QUIC_SUCCESS: true CLAIM: webtransport-quic-verified`,
frame title `Example Domain`, zero console/network errors.

`probe.mjs` is a small CDP diagnostic that reproduces the WebTransport
handshake with arbitrary Chrome flags; `probe-*.json` artifacts are transient.
