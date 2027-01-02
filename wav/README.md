# `wav` — Verified RIFF/WAVE Container Reader, Writer & Sample Codec (`wav.codec`)

Standalone pure-Rhenium, zero-`unsafe`, zero-allocation RIFF/WAVE reader, writer, and PCM/IEEE-float sample codec written in pure Rhenium. Memory, bounds, arithmetic, aliasing, and loop-termination safety are statically certified with kernel-only proofs (`--no-abort-alloc --verify-translation --checked-exports`, **469/469** elementary kernel-checked obligations, `domain_step=0`, empty `nm -u`, zero trap instructions, `<= 4 KiB` call-graph stack budget).

## Features

- **RIFF/WAVE Parser (`rhn_wav_parse`):**
  - Supports PCM (`0x0001`: 8/16/24/32-bit), IEEE float (`0x0003`: 32/64-bit), and `WAVE_FORMAT_EXTENSIBLE` (`0xFFFE`: `KSDATAFORMAT_SUBTYPE_PCM` and `KSDATAFORMAT_SUBTYPE_IEEE_FLOAT` GUIDs, `valid_bits_per_sample`, and `channel_mask`).
  - Plain PCM and IEEE float `fmt ` chunks require exact size `16` bytes, or `18` bytes with `cbSize == 0`.
  - Enforces strict RIFF bounds (`8 + riff_size <= src.len`), bounded chunk iteration (`<= 4,096` chunks), arbitrary chunk ordering (`JUNK`, `LIST`, `fact`, `bext` safely skipped), duplicate `fmt `/`data` rejection, `channels` in `1..64`, `sample_rate` in `1..15,360,000` Hz, `block_align == channels * (bits_per_sample / 8)`, `byte_rate == sample_rate * block_align`, and `data_size % block_align == 0`.
  - Yields exact `frame_count`, `sample_count`, and zero-copy `data_offset` / `data_size` bounds within `src`.
- **Sample Codecs (zero `libm`):**
  - `rhn_wav_decode_pcm16_to_f32` / `rhn_wav_encode_f32_to_pcm16` and `rhn_wav_decode_pcm24_to_f32` / `rhn_wav_encode_f32_to_pcm24`: pure-integer IEEE-754 scaling with **round-half-away-from-zero**, clamping `[-1.0, +1.0]` / `±Inf` to full scale and mapping `NaN` to `0`.
  - `rhn_wav_decode_pcm24_to_i32` / `rhn_wav_encode_i32_to_pcm24` and `rhn_wav_decode_f32_le` / `rhn_wav_encode_f32_le`.
- **Atomic WAV Writer (`rhn_wav_header_size`, `rhn_wav_calc_file_size`, `rhn_wav_write`):**
  - Validates `WavSpec`, alignment, and destination buffer size atomically before writing any bytes; emits compact 44-byte (PCM / IEEE float) or 68-byte (`WAVE_FORMAT_EXTENSIBLE`) headers plus a `0x00` RIFF pad byte whenever `pcm_data.len` is odd.

## C ABI Limits & `--checked-exports` Contract

- Encoded WAV byte buffers are capped at **256 MiB** (`268,435,456` B); `rhn_wav_encode_f32_to_pcm16` accepts up to `134,217,728` `float32` samples (`512 MiB` input -> `256 MiB` PCM16) and `rhn_wav_encode_*_to_pcm24` up to `89,478,485` samples.
- All `export c` entry points ship with `--checked-exports` `*_checked` boundary wrappers validating non-null pointers, alignment, and `noalias` non-overlap.

## Build, Certify & Test

Requires GNU Make 4.3+ (grouped targets `&:`).

```bash
make check RHENIUMC=/path/to/rheniumc RHENIUM_VERIFY_CERT=/path/to/rhenium-verify-cert
```

## License

Dual-licensed under [Apache-2.0](../LICENSE-APACHE) or [MIT](../LICENSE-MIT), at your option.
