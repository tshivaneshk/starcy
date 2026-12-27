# Benchmark Baseline (`DET-01`)

Target corpus for per-rule precision/recall evaluation (TP / FP / FN):

| Corpus App | Status | Notes |
|---|---|---|
| Starcy built-in rule fixtures | **Automated in CI** (`test_rules_fixtures`) | Verified on every `cargo test` run |
| OVAA | Pending external APK fetch | Run `starcy scan ovaa.apk --profile standard --out bench/ovaa` |
| InsecureShop | Pending external APK fetch | Run `starcy scan insecureshop.apk --profile standard --out bench/insecureshop` |
| AndroGoat | Pending external APK fetch | Run `starcy scan androgoat.apk --profile standard --out bench/androgoat` |
| DIVA | Pending external APK fetch | Run `starcy scan diva.apk --profile standard --out bench/diva` |
| InjuredAndroid | Pending external APK fetch | Run `starcy scan injuredandroid.apk --profile standard --out bench/injuredandroid` |
| Ghera | Pending external APK fetch | Evaluate per-category benign/malicious APK pairs |

## CI Regression Gate

Built-in rule fixtures and DET-02/DET-05/DET-06 unit fixtures run in `cargo test` and fail CI on any TP drop or new FP.
External vulnerable APKs are **not** committed to the repository due to binary size and redistribution rules.
