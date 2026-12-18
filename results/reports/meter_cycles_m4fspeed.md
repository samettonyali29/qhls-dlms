# Q-HLS meter on the STM32F407 (Cortex-M4): pqm4 `m4fspeed` build, 24 MHz

Source: `results/raw/m4/m4fspeed_24.log`. done checks=1131 fails=0 ALL PASSED.

All cycle counts are DWT cycles of `qhls_meter_handle()` (minimum over the replays; the spread is the max-min over replays, caused by the SysTick interrupt). 24 MHz = 0 flash wait states (pqm4 benchmark setting); 168 MHz = 5 wait states with the ART accelerator.

## Meter compute per association (positive vectors)

| Profile | Carr. | Steps (in→out B) | Cycles @24 MHz | ms @24 MHz | Cycles @168 MHz | ms @168 MHz | Peak stack B | ML-KEM | P-256 | GCM | Other (SHA-256, HKDF, codec) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Standard | (a) | 156→156, 2291→2204, 33→5, 32→37 | 6,042,878 | 251.8 | - | - | 11060 | 42% | 49% | 0.8% | 8% |
| Standard | (b) | 2434→2353, 33→5, 32→37 | 6,032,209 | 251.3 | - | - | 11420 | 42% | 49% | 0.8% | 8% |
| Compact | (a) | 156→156, 1907→1884, 33→5, 32→37 | 5,748,650 | 239.5 | - | - | 10948 | 40% | 51% | 0.8% | 8% |
| Compact | (b) | 2050→2033, 33→5, 32→37 | 5,727,103 | 238.6 | - | - | 11420 | 40% | 51% | 0.8% | 8% |
| Light | (a) | 156→156, 1587→1564, 33→5, 32→37 | 4,930,616 | 205.4 | - | - | 8756 | 31% | 60% | 1.0% | 8% |
| Light | (b) | 1730→1713, 33→5, 32→37 | 4,931,394 | 205.5 | - | - | 9228 | 31% | 60% | 1.0% | 8% |
| Static | (a) | 156→156, 1107→1116, 33→5, 32→37 | 5,259,311 | 219.1 | - | - | 11060 | 37% | 56% | 0.9% | 7% |
| Static | (b) | 1250→1265, 33→5, 32→37 | 5,257,820 | 219.1 | - | - | 11420 | 36% | 56% | 0.9% | 7% |

Per step (24 MHz). In the last column, `name=C:N` gives the cycles `name` cost **in total**
over its `N` calls in that step, not per call; `meter_primitives.csv` has the per-call figures.

| Profile | Carr. | Step | in→out B | Cycles | Spread | Stack B | Primitives (cycles:calls) |
|---|---|---:|---|---:|---:|---:|---|
| Standard | (a) | 0 | 156→156 | 339,309 | 0 | 2324 | p256_valid=1,664:1 p256_public=307,627:1 |
| Standard | (a) | 2 | 2291→2204 | 5,654,256 | 34 | 11060 | kem_encaps=1,268,805:2 kem_decaps=1,293,920:1 p256_ecdh=2,627,628:3 |
| Standard | (a) | 4 | 33→5 | 1,246 | 0 | 192 |  |
| Standard | (a) | 6 | 32→37 | 48,067 | 0 | 1192 | gcm=47,539:2 |
| Standard | (b) | 0 | 2434→2353 | 5,982,896 | 0 | 11420 | kem_encaps=1,257,607:2 kem_decaps=1,293,914:1 p256_valid=1,648:1 p256_public=307,627:1 p256_ecdh=2,627,628:3 |
| Standard | (b) | 2 | 33→5 | 1,246 | 0 | 192 |  |
| Standard | (b) | 4 | 32→37 | 48,067 | 0 | 1192 | gcm=47,539:2 |
| Compact | (a) | 0 | 156→156 | 339,314 | 0 | 2324 | p256_valid=1,664:1 p256_public=307,627:1 |
| Compact | (a) | 2 | 1907→1884 | 5,360,023 | 32 | 10948 | kem_encaps=995,057:2 kem_decaps=1,315,950:1 p256_ecdh=2,627,628:3 |
| Compact | (a) | 4 | 33→5 | 1,246 | 0 | 192 |  |
| Compact | (a) | 6 | 32→37 | 48,067 | 0 | 1192 | gcm=47,539:2 |
| Compact | (b) | 0 | 2050→2033 | 5,677,790 | 33 | 11420 | kem_encaps=995,147:2 kem_decaps=1,293,882:1 p256_valid=1,648:1 p256_public=307,627:1 p256_ecdh=2,627,628:3 |
| Compact | (b) | 2 | 33→5 | 1,246 | 0 | 192 |  |
| Compact | (b) | 4 | 32→37 | 48,067 | 0 | 1192 | gcm=47,539:2 |
| Light | (a) | 0 | 156→156 | 339,317 | 0 | 2324 | p256_valid=1,664:1 p256_public=307,627:1 |
| Light | (a) | 2 | 1587→1564 | 4,541,986 | 0 | 8756 | kem_encaps=742,461:2 kem_decaps=789,387:1 p256_ecdh=2,627,628:3 |
| Light | (a) | 4 | 33→5 | 1,246 | 0 | 192 |  |
| Light | (a) | 6 | 32→37 | 48,067 | 0 | 1192 | gcm=47,539:2 |
| Light | (b) | 0 | 1730→1713 | 4,882,081 | 33 | 9228 | kem_encaps=742,516:2 kem_decaps=789,793:1 p256_valid=1,648:1 p256_public=307,627:1 p256_ecdh=2,627,628:3 |
| Light | (b) | 2 | 33→5 | 1,246 | 0 | 192 |  |
| Light | (b) | 4 | 32→37 | 48,067 | 0 | 1192 | gcm=47,539:2 |
| Static | (a) | 0 | 156→156 | 339,317 | 0 | 2324 | p256_valid=1,664:1 p256_public=307,627:1 |
| Static | (a) | 2 | 1107→1116 | 4,870,681 | 33 | 11060 | kem_encaps=624,738:1 kem_decaps=1,295,622:1 p256_ecdh=2,627,628:3 |
| Static | (a) | 4 | 33→5 | 1,246 | 0 | 192 |  |
| Static | (a) | 6 | 32→37 | 48,067 | 0 | 1192 | gcm=47,539:2 |
| Static | (b) | 0 | 1250→1265 | 5,208,507 | 33 | 11420 | kem_encaps=624,077:1 kem_decaps=1,294,102:1 p256_valid=1,648:1 p256_public=307,627:1 p256_ecdh=2,627,628:3 |
| Static | (b) | 2 | 33→5 | 1,246 | 0 | 192 |  |
| Static | (b) | 4 | 32→37 | 48,067 | 0 | 1192 | gcm=47,539:2 |

## Primitives (10 runs each)

| Primitive | min @24 MHz | max | avg | ms @24 MHz | avg @168 MHz | ms @168 MHz | Stack B |
|---|---:|---:|---:|---:|---:|---:|---:|
| mlkem768_keygen | 624,912 | 636,615 | 627,489 | 26.15 | - | - | 7804 |
| mlkem768_encaps | 623,332 | 623,364 | 623,335 | 25.97 | - | - | 6476 |
| mlkem768_decaps_seed | 1,294,273 | 1,294,273 | 1,294,273 | 53.93 | - | - | 10036 |
| mlkem512_keygen | 383,667 | 384,534 | 383,986 | 16.00 | - | - | 5940 |
| mlkem512_encaps | 371,000 | 371,000 | 371,000 | 15.46 | - | - | 5412 |
| mlkem512_decaps_seed | 789,932 | 789,932 | 789,932 | 32.91 | - | - | 7844 |
| p256_valid | 1,680 | 1,680 | 1,680 | 0.07 | - | - | 340 |
| p256_public | 307,667 | 307,667 | 307,667 | 12.82 | - | - | 1692 |
| p256_ecdh | 875,905 | 875,941 | 875,908 | 36.50 | - | - | 1684 |
| gcm_enc_16B | 22,085 | 22,085 | 22,085 | 0.92 | - | - | 1032 |
| gcm_enc_64B | 29,144 | 29,144 | 29,144 | 1.21 | - | - | 1032 |
| gcm_enc_1024B | 208,109 | 208,109 | 208,109 | 8.67 | - | - | 1032 |
| sha256_1024B | 65,204 | 65,208 | 65,204 | 2.72 | - | - | 544 |
| hkdf_extract_expand | 43,591 | 43,592 | 43,591 | 1.82 | - | - | 976 |

## Footprint (from `build/m4fspeed/qhls_m4_24.map`)

| Component | Flash B | Static RAM B |
|---|---:|---:|
| Q-HLS state machine (qhls.c) | 8,671 | 0 |
| SHA-256 / HMAC / HKDF (sha256.c) | 3,636 | 0 |
| backend glue + GCM (qhls_crypto_m4.c) | 1,620 | 56 |
| ML-KEM-768 (pqm4) | 15,364 | 0 |
| ML-KEM-512 (pqm4) | 15,208 | 0 |
| Keccak / FIPS 202 (pqm4) | 9,404 | 0 |
| AES-256 fixsliced (pqm4) | 5,772 | 0 |
| GHASH ctmul (BearSSL) | 908 | 0 |
| P-256 (P256-Cortex-M4) | 5,836 | 0 |
| libc / libgcc (memcpy etc.) | 1,612 | 0 |
| harness: main, vectors, HAL, libopencm3 | 553,388 | 23,263 |
| **meter total (all but the harness)** | **68,031** | **56** |
