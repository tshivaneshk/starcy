# Starcy benchmarks and memory checks

Commands for the performance and safety checks in `docs/spec/M8.md` and `docs/spec/acceptance.md`.

## 200 MiB+ streaming guard

Writes a 205 MiB temp file in chunks, hashes it twice with `compute_hashes` without loading it into memory, checks that SHA-256/SHA-1/MD5 match across both passes, and verifies that synthetic zip bombs fail on entry-size, total-size, and compression-ratio limits. Temp files are removed automatically.

```powershell
cargo test -p starcy-native --test streaming_guard -- --nocapture
```

For release-mode timing:

```powershell
cargo test --release -p starcy-native --test streaming_guard -- --nocapture
```

## Warm-cache rescan timing

Compare a cold scan with a repeat scan of the same APK:

```powershell
Measure-Command { .\target\release\starcy.exe scan path\to\sample.apk --profile quick --offline }
Measure-Command { .\target\release\starcy.exe scan path\to\sample.apk --profile quick --offline --keep-cache }
```

## Related test suites

```powershell
cargo test -p starcy-native --test native_tests -q
cargo test -p starcy-native --test streaming_guard -q
```
