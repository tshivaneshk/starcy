# Starcy Benchmarks & Memory-Guard Checks

This directory documents the repeatable performance and memory-safety checks required by `docs/spec/M8.md` and `docs/spec/acceptance.md`.

## Streaming 200 MiB+ Guard Test

Verifies that Stage 0 streaming hashing (`compute_hashes`) handles a 205 MiB chunk-written artifact without loading it into RAM, produces deterministic lowercase SHA-256/SHA-1/MD5 digests across two passes, and rejects synthetic zip bombs across entry-byte, total-byte, and compression-ratio caps. All temporary artifacts are cleaned up automatically via `tempfile`.

```powershell
cargo test -p starcy-native --test streaming_guard -- --nocapture
```

For release-profile throughput numbers:

```powershell
cargo test --release -p starcy-native --test streaming_guard -- --nocapture
```

## Warm-Cache Rescan Timing Check

Verifies that rescanning an unchanged APK hits the content-addressed cache and completes in seconds:

```powershell
# Cold scan (populates cache)
Measure-Command { .\target\release\starcy.exe scan path\to\sample.apk --profile quick --offline }

# Warm rescan (should hit content-addressed cache)
Measure-Command { .\target\release\starcy.exe scan path\to\sample.apk --profile quick --offline }
```

## Related Hardening Suites

```powershell
cargo test -p starcy-native --test native_tests -q
cargo test -p starcy-native --test streaming_guard -q
```
