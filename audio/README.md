# Verified Audio Container Parsers & WAV Codec (`audio`)

Clean-room, zero-`unsafe`, zero-allocation RIFF/WAVE reader/writer/sample codec (`audio.wav`) and RFC 9639 FLAC metadata & frame-header inspector with CRC-8/CRC-16 verification (`audio.flac_meta`). Memory, bounds, arithmetic, aliasing, and loop-termination safety are statically certified under `--minimal-tcb --no-abort-alloc --verify-translation --checked-exports` (**870/870** elementary kernel-checked obligations: `469` in `audio.wav` + `401` in `audio.flac_meta`, `domain_step=0`, empty `nm -u`, zero trap instructions, `<= 4 KiB` call-graph stack budget), and functional/security conformance is verified against real `ffmpeg`-encoded WAV/FLAC files, RFC 9639 test vectors, 60+ adversarial audio CVEs, and `PROT_NONE` guard-page truncation tests.

## Modules

### `audio.wav` (`wav.rhn`)
- **RIFF/WAVE Parser (`rhn_wav_parse`):**
  - Supports PCM (`0x0001`: 8/16/24/32-bit), IEEE float (`0x0003`: 32/64-bit), and `WAVE_FORMAT_EXTENSIBLE` (`0xFFFE`: `KSDATAFORMAT_SUBTYPE_PCM` and `KSDATAFORMAT_SUBTYPE_IEEE_FLOAT` GUIDs, `valid_bits_per_sample`, and `channel_mask`).
  - Plain PCM and IEEE float `fmt ` chunks require exact size `16` bytes, or `18` bytes with `cbSize == 0`.
  - Enforces strict RIFF bounds (`8 + riff_size <= src.len`), bounded chunk iteration (`<= 4,096` chunks), arbitrary chunk ordering (`JUNK`, `LIST`, `fact`, `bext` safely skipped), duplicate `fmt `/`data` rejection, `channels` in `1..64`, `sample_rate` in `1..15,360,000` Hz, `block_align == channels * (bits_per_sample / 8)` (eliminating `block_align == 0` division-by-zero and frame-size mismatch CVEs), `byte_rate == sample_rate * block_align`, and `data_size % block_align == 0`. Mid-stream odd-sized chunks step past 1 RIFF pad byte (pad byte value ignored); an odd final chunk ending exactly at `riff_end` without a trailing pad byte is tolerated for compatibility.
  - Yields exact `frame_count`, `sample_count`, and zero-copy `data_offset` / `data_size` bounds within `src`.
- **Sample Codecs (zero `libm`):**
  - `rhn_wav_decode_pcm16_to_f32` / `rhn_wav_encode_f32_to_pcm16` and `rhn_wav_decode_pcm24_to_f32` / `rhn_wav_encode_f32_to_pcm24`: pure-integer IEEE-754 scaling with **round-half-away-from-zero** (`±0.5 / 2^N` rounds to `±1`), clamping `[-1.0, +1.0]` / `±Inf` to full scale and mapping `NaN` to `0`.
  - `rhn_wav_decode_pcm24_to_i32` / `rhn_wav_encode_i32_to_pcm24` and `rhn_wav_decode_f32_le` / `rhn_wav_encode_f32_le`.
- **Atomic WAV Writer (`rhn_wav_header_size`, `rhn_wav_calc_file_size`, `rhn_wav_write`):**
  - Validates `WavSpec`, alignment, and destination buffer size atomically before writing any bytes; emits compact 44-byte (PCM / IEEE float) or 68-byte (`WAVE_FORMAT_EXTENSIBLE`) headers without an optional `fact` chunk, plus a `0x00` RIFF pad byte whenever `pcm_data.len` is odd.

### `audio.flac_meta` (`flac_meta.rhn`)
- **Streaming Metadata Block Iterator (`rhn_flac_meta_init`, `rhn_flac_meta_next`):**
  - Verifies `"fLaC"` magic, enforces mandatory first 34-byte `STREAMINFO`, rejects duplicate `STREAMINFO` and forbidden type `127`, skips reserved types `7..126`, enforces strict `is_last` termination, bounds block count to `4,096`, and maintains hardened sticky error states. Callers must pass the same backing `src` buffer across calls to a cursor.
- **Typed Metadata Block Parsers & Validators:**
  - `rhn_flac_parse_streaminfo`: enforces `min_block_size >= 16`, `max_block_size >= min_block_size`, RFC 9639 §1/§8.2 20-bit `sample_rate` in `1..1,048,575` Hz (audio-only policy intentionally rejecting `0`), `channels` in `1..8`, `bits_per_sample` in `4..32`, 36-bit `total_samples`, and 128-bit MD5.
  - `rhn_flac_validate_padding` (all-zero byte check per RFC 9639 §8.3), `rhn_flac_parse_application_id`, `rhn_flac_validate_seektable` / `rhn_flac_parse_seektable_count` / `rhn_flac_parse_seekpoint` (RFC 9639 §8.5.1 `18`-byte entries, strictly ascending unique sample numbers, trailing-only placeholders), `rhn_flac_parse_vorbis_comment_header` (bounds-checked LE vendor & user comments with zero trailing bytes), `rhn_flac_validate_cuesheet` (RFC 9639 §8.7 reserved bits, mandatory lead-out track `170`/`255`, unique nonzero track numbers, sequential index numbers, CD-DA 588-sample & 100-track/index rules), `rhn_flac_parse_picture_header` (zero trailing bytes), and one-shot `rhn_flac_validate_container` (also enforcing RFC 9639 §8.5/§8.6/§8.8 single-instance limits on `SEEKTABLE`, `VORBIS_COMMENT`, and `PICTURE` types 1 and 2).
  - Note: `VORBIS_COMMENT` and `PICTURE` string fields are returned as raw zero-copy byte spans without UTF-8 or URI validation; per RFC 9639 §8.8, a `PICTURE` MIME type of `"-->"` indicates the data span is a URI rather than inline image bytes.
- **RFC 9639 §9.1 Frame Header Parser & Checksums:**
  - `rhn_flac_parse_frame_header` & `rhn_flac_parse_frame_header_with_streaminfo`: verifies the 15-bit sync code (`0x7FFC`, i.e. 14-bit `0x3FFE` + mandatory zero bit), reserved bits, blocking strategy, block-size / sample-rate / channel-assignment / sample-size tables (including 8/16-bit uncommon fields, RFC 9639 §9.1.6 forbidding 16-bit `0xFFFF` = 65536 block size, and rejecting zero uncommon sample rates), strict canonical 1..7-byte UTF-8 frame/sample numbers (rejecting overlong sequences and 7-byte numbers in fixed-blocksize mode), and header CRC-8. `*_with_streaminfo` verifies non-zero frame sample rate, bit depth, channel count, and `block_size <= max_block_size` against `STREAMINFO` before inheriting zero fields. Note: per RFC 9639, block sizes `1..15` are valid only in the final frame of a stream.
  - `rhn_flac_crc8` (`x^8 + x^2 + x + 1`, poly `0x07`, total over any slice length), `rhn_flac_crc16` (`x^16 + x^15 + x^2 + 1`, poly `0x8005`, total over any slice length), and `rhn_flac_verify_frame_crc16`.

## C ABI Limits & `--checked-exports` Contract

- Encoded audio/container byte buffers are capped at **256 MiB** (`268,435,456` B); `rhn_wav_encode_f32_to_pcm16` accepts up to `134,217,728` `float32` samples (`512 MiB` input -> `256 MiB` PCM16), `rhn_wav_encode_*_to_pcm24` up to `89,478,485` samples (`~341 MiB` input), and `rhn_flac_crc8`/`rhn_flac_crc16` are total over any slice length.
- All `export c` entry points ship with `--checked-exports` `*_checked` boundary wrappers validating non-null pointers, alignment, and `noalias` non-overlap. Callers must check **both** `status == RHENIUM_CHECKED_OK` and `*out_result == 0` (or `1` for `ERR_END_OF_METADATA`).
- All compiled object files (`wav.o`, `flac_meta.o`) have empty `nm -u`, zero trap instructions (`ud2`/`int3`/`brk`/`udf`), clean C++20 headers, and fit within a `<= 4,096 B` call-graph stack budget.

## Build, Certify & Test

Requires GNU Make 4.3+ (grouped targets `&:`).

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```
