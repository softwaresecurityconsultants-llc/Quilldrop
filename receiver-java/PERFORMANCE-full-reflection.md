# Performance measurements

Java 11; 2 separate JVM forks per variant; five timed samples per workload per fork. Values are medians of fork medians. Startup uses seven fresh JVMs per variant. No JVM tuning flags or agents. Measurements are directional and machine-specific; this is not JMH.

| Variant | Startup (`check`), ms | Runtime JAR, KiB | Class files, KiB |
| --- | ---: | ---: | ---: |
| original | 366.0 | 26.1 | 51.8 |
| obfuscated | 568.2 | 512.7 | 684.1 |
| protected | 567.5 | 514.3 | 686.7 |
| three_levels | 509.1 | 514.9 | 687.9 |

| Operation | Original, µs/op | Obfuscated, µs/op | Protected, µs/op | Three levels, µs/op | Default / original |
| --- | ---: | ---: | ---: | ---: | ---: |
| safe_filename | 0.17 | 65.15 | 203.06 | 132.51 | 388.90× |
| parse_json_1KiB | 14.51 | 20202.53 | 27845.16 | 35087.72 | 1392.30× |
| serialize_json_1KiB | 31.23 | 2163.40 | 2220.05 | 4535.11 | 69.28× |
| sha256_1KiB | 16.10 | 17.70 | 34.72 | 32.33 | 1.10× |
| gcm_encrypt_64KiB | 2412.16 | 1648.61 | 2911.41 | 2361.20 | 0.68× |
| seal_unpack_1KiB | 12823.92 | 32298.28 | 50623.55 | 59495.52 | 2.52× |

| Operation | Original allocation, bytes/op | Obfuscated allocation, bytes/op | Protected allocation, bytes/op | Three levels allocation, bytes/op |
| --- | ---: | ---: | ---: | ---: |
| safe_filename | 148 | 51,128 | 149,504 | 103,878 |
| parse_json_1KiB | 6,640 | 9,975,792 | 15,991,656 | 19,739,948 |
| serialize_json_1KiB | 10,920 | 1,978,064 | 2,016,312 | 3,949,350 |
| sha256_1KiB | 4,449 | 15,939 | 16,050 | 25,083 |
| gcm_encrypt_64KiB | 73,832 | 88,808 | 99,736 | 99,689 |
| seal_unpack_1KiB | 279,360 | 13,584,100 | 20,222,592 | 29,432,223 |

The harness uses one cached reflective entry call for each implementation. Key generation and class loading are outside operation timings; the startup measurement includes class loading and the real storage check. RSA/ECDSA/AES use synthetic fixture data. Allocation is current-thread allocated bytes, not retained heap or peak RSS. CPU frequency, JIT, GC, and host load can affect results. Full sample values and collection counts are in PERFORMANCE.json.

<!-- Copyright (c) 2026 Software Security Consultants, LLC. | SPDX-License-Identifier: MIT -->
