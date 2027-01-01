# Performance measurements

Java 11; 2 JVM forks per variant; five timed samples per workload per fork. Startup uses seven fresh JVMs per variant. No tuning flags or agents. Directional measurements, not JMH.

| Variant | Startup check, ms | Runtime JAR, KiB |
| --- | ---: | ---: |
| original | 298.1 | 26.3 |
| obfuscated | 350.1 | 454.8 |
| protected | 413.8 | 456.5 |
| three_levels | 388.9 | 457.1 |

| Operation | Original, µs/op | Obfuscated, µs/op | Protected, µs/op | Three levels, µs/op | Protected / original |
| --- | ---: | ---: | ---: | ---: | ---: |
| gcm_encrypt_64KiB | 1675.57 | 2045.58 | 3235.13 | 2028.02 | 1.93× |
| parse_json_1KiB | 9.31 | 12.61 | 10.22 | 11.49 | 1.10× |
| safe_filename | 0.16 | 1.30 | 0.54 | 0.97 | 3.45× |
| seal_unpack_1KiB | 10032.88 | 11622.46 | 12053.28 | 13070.29 | 1.20× |
| serialize_json_1KiB | 4.82 | 4.04 | 4.95 | 4.11 | 1.03× |
| sha256_1KiB | 7.15 | 6.92 | 17.24 | 11.69 | 2.41× |

| Operation | Original allocation, bytes/op | Obfuscated | Protected | Three levels |
| --- | ---: | ---: | ---: | ---: |
| gcm_encrypt_64KiB | 73784 | 92039 | 102096 | 106136 |
| parse_json_1KiB | 6640 | 12032 | 12020 | 12020 |
| safe_filename | 124 | 2716 | 2920 | 2932 |
| seal_unpack_1KiB | 278893 | 531811 | 567078 | 714612 |
| serialize_json_1KiB | 10864 | 11392 | 11448 | 11392 |
| sha256_1KiB | 4372 | 4700 | 4792 | 4780 |

JSON and generic hashing/encoding utilities use direct standard-library calls in the balanced profiles. Sensitive seal/unpack, signing, encryption, storage and session flow remain obfuscated. SHA-256 algorithms and validation behavior are unchanged. Thread allocation is not retained heap or peak RSS. Key generation, GUI and transport are excluded from warm operation timings. Full samples are in PERFORMANCE.json.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
