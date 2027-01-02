# Verified RFC 6455 WebSocket Wire Framing (`websocket.frame`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation RFC 6455 WebSocket frame parser, encoder, portable 16-byte SIMD XOR masker, streaming RFC 3629 UTF-8 validator, Close payload validator, and fragmentation state machine certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, `domain_step=0`, `const=0`, zero Rhenium runtime or heap-allocator symbols).

## Scope & RFC 6455 / Autobahn Guarantees

- **Strict Frame Header Parser (`ws_parse_frame_header`):**
  - Enforces RFC 6455 §5.2 opcodes (`0x0` Continuation, `0x1` Text, `0x2` Binary, `0x8` Close, `0x9` Ping, `0xA` Pong; rejects reserved `0x3..0x7` and `0xB..0xF`).
  - Validates `RSV1..3` against the caller-negotiated `allowed_rsv` bitmask (`WS_RSV_NONE = 0`, `WS_RSV1 = 4`, `WS_RSV2 = 2`, `WS_RSV3 = 1`). Note that `ws_parse_frame_header` alone enforces only `allowed_rsv` per RFC 6455 §5.2; RFC 7692 §6.1 rejection of `RSV1` on control and continuation frames is enforced by `WsMessageState` (callers using only `ws_parse_frame_header` with `WS_RSV1` should apply that check directly).
  - Enforces role-based masking per RFC 6455 §5.1 (`WS_ROLE_ANY = 0`, `WS_ROLE_SERVER = 1` requiring `MASK == 1`, `WS_ROLE_CLIENT = 2` requiring `MASK == 0`).
  - Enforces control-frame invariants (`FIN == 1`, `payload_len <= 125`) immediately once the first 2 bytes are available (`buf.len < 2` returns `ERR_INCOMPLETE`).
  - Enforces strict minimal-length canonical encoding (`16-bit >= 126`, `64-bit >= 65536`), MSB=0 on 64-bit lengths (`<= 2^63 - 1`), and caller `max_payload_len` (note `max_payload_len` applies to all frames including control frames), cleanly separating `ERR_INCOMPLETE` (`1`) from fatal protocol/size errors (`< 0`).
- **Portable 16-Byte SIMD XOR Masker (`ws_apply_mask`, `ws_apply_mask_offset`, `ws_apply_mask_copy`):**
  - Portable `u8x16` SIMD XOR loop + tail supporting arbitrary 64-bit streaming chunk offsets (`stream_offset & 3`) with zero OOB.
- **Strict Streaming RFC 3629 UTF-8 Validator (`WsUtf8State`):**
  - 9-state RFC 3629 DFA with 16-byte SIMD ASCII fast path, fail-fast rejection of overlong encodings, UTF-16 surrogates (`U+D800..U+DFFF`), and codepoints `> U+10FFFF`, and exact multi-byte codepoint continuity across WebSocket continuation fragments.
- **Close Payload Parser & Encoder (`ws_is_valid_close_code`, `ws_parse_close_payload`, `ws_encode_close_payload`):**
  - Enforces the strict RFC 6455 §7.4.1 / Autobahn wire status code set (`1000..=1003`, `1007..=1011`, `3000..=4999`; codes `< 1000`, `1004`, `1005`, `1006`, `1012..=2999` including `1015`, and `>= 5000` are rejected), rejects 1-byte close payloads (`ERR_INVALID_CLOSE_CODE`) and `> 125`-byte payloads (`ERR_PROTOCOL`), and strictly validates UTF-8 close reasons.
- **Zero-Allocation Fragmentation State Machine (`WsMessageState`):**
  - Allows interleaved Ping, Pong, and Close control frames inside fragmented data messages without disturbing active Text UTF-8 state, and validates Close status codes and UTF-8 reasons even when streamed chunk-by-chunk.
  - Rejects stray continuation frames, nested data frames before `FIN == 1`, fragmented/oversized control frames, `RSV1` on control or continuation frames (RFC 7692 §6.1), invalid streaming Close payloads, and messages exceeding the cumulative `max_message_len` budget, entering a sticky error state until re-initialized via `ws_msg_init`.
  - When `allowed_rsv` permits extension bits such as `WS_RSV1` (RFC 7692 `permessage-deflate`), `WsMessageState` records `msg_rsv` on the initial data frame and defers UTF-8 validation on compressed Text wire bytes so callers can validate UTF-8 after inflation.
  - Upon receiving a valid Close frame, `st.close_received` is set to `1` and the first Close frame's status code is preserved in `st.close_code`; callers should stop delivering subsequent application data per RFC 6455 §1.4.
- **Canonical Minimal-Length Encoders (`ws_encoded_header_len`, `ws_encode_frame_header`, `ws_encode_frame`):**
  - Emits minimal RFC 6455 headers (`2..=14` bytes) and checks full output capacity atomically before writing any bytes to `dst`.
  - `ws_encode_frame` derives wire payload length strictly from `payload.len`, validates Close payloads (code + UTF-8 reason) on `WS_OP_CLOSE`, and applies single-pass SIMD masking when `hdr.masked != 0`. `ws_encode_frame_header` validates Close header length (`!= 1`, `<= 125`) only since it does not inspect payload bytes.
  - Per RFC 6455 §5.3, client callers setting `hdr.masked = 1` are responsible for supplying a fresh, unpredictable 4-byte `mask_key` for every frame.

## C ABI Status Codes, Constants & `--checked-exports`

| Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `ERR_OK` | Operation succeeded. |
| `1` | `ERR_INCOMPLETE` | More input bytes are required to finish parsing the frame header. |
| `-1` | `ERR_INVALID_ARG` | Invalid argument, slice length `> 256 MiB`, invalid mask key length (`!= 4`), invalid encoder fields, or uninitialized/corrupted/sticky-error state. |
| `-2` | `ERR_PROTOCOL` | RFC 6455 protocol violation (close code `1002`). |
| `-3` | `ERR_PAYLOAD_TOO_LARGE` | Frame or cumulative fragmented message exceeds configured limit (close code `1009`). |
| `-4` | `ERR_INVALID_UTF8` | Invalid or truncated RFC 3629 UTF-8 in Text frame or Close reason (close code `1007`). |
| `-5` | `ERR_INVALID_CLOSE_CODE` | Invalid Close status code or 1-byte Close payload (close code `1002`). |
| `-6` | `ERR_BUF_TOO_SMALL` | Caller output buffer is too small (`dst` left unmodified, `out_len = 0`). |

Key C ABI enum/flag values:
- Opcodes: `CONTINUATION=0x0`, `TEXT=0x1`, `BINARY=0x2`, `CLOSE=0x8`, `PING=0x9`, `PONG=0xA`.
- Roles: `WS_ROLE_ANY=0`, `WS_ROLE_SERVER=1`, `WS_ROLE_CLIENT=2`.
- RSV bitmask: `WS_RSV_NONE=0`, `WS_RSV1=4`, `WS_RSV2=2`, `WS_RSV3=1`.

Error-path and boundary notes:
- Parsers zero-initialize their output struct on error/incomplete; encoders zero `out_len` and leave `dst` unmodified on error.
- Empty slices `(NULL, 0)` are accepted by both raw `rhn_ws_*` and `rhn_ws_*_checked` functions (zero-length slices never dereference the pointer).
- Every `export c` symbol ships with a `<sym>_checked` C-boundary wrapper validating non-null pointers (for non-empty slices and `out` pointers), alignment, size overflow, and writable-output non-overlap; on non-`RHENIUM_CHECKED_OK` returns, the kernel is not invoked and outputs remain unchanged.

## Build, Certify & Test

Requires GNU Make 4.3+ (for `&:` grouped targets), `rheniumc`, `rhenium-verify-cert`, `cc`, and `ar`:

```bash
make lib   RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
