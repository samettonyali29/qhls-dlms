# Q-HLS meter on the STM32F407 (Cortex-M4): pqm4 `m4fstack` build, 24 and 168 MHz

Source: `results/raw/m4/m4fstack_24.log` and `results/raw/m4/m4fstack_168.log`. done checks=1131 fails=0 ALL PASSED.

All cycle counts are DWT cycles of `qhls_meter_handle()` (minimum over the replays; the spread is the max-min over replays, caused by the SysTick interrupt). 24 MHz = 0 flash wait states (pqm4 benchmark setting); 168 MHz = 5 wait states with the ART accelerator.

## Meter compute per association (positive vectors)

| Profile | Carr. | Steps (in→out B) | Cycles @24 MHz | ms @24 MHz | Cycles @168 MHz | ms @168 MHz | Peak stack B | ML-KEM | P-256 | GCM | Other (SHA-256, HKDF, codec) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Standard | (a) | 156→156, 2291→2204, 33→5, 32→37 | 6,059,916 | 252.5 | 7,252,122 | 43.2 | 7388 | 43% | 48% | 0.8% | 8% |
| Standard | (b) | 2434→2353, 33→5, 32→37 | 6,049,165 | 252.0 | 7,236,690 | 43.1 | 7860 | 42% | 49% | 0.8% | 8% |
| Compact | (a) | 156→156, 1907→1884, 33→5, 32→37 | 5,762,614 | 240.1 | 6,868,622 | 40.9 | 7388 | 40% | 51% | 0.8% | 8% |
| Compact | (b) | 2050→2033, 33→5, 32→37 | 5,741,061 | 239.2 | 6,837,662 | 40.7 | 7860 | 40% | 51% | 0.8% | 8% |
| Light | (a) | 156→156, 1587→1564, 33→5, 32→37 | 4,936,449 | 205.7 | 5,783,211 | 34.4 | 5716 | 31% | 59% | 1.0% | 8% |
| Light | (b) | 1730→1713, 33→5, 32→37 | 4,937,224 | 205.7 | 5,783,634 | 34.4 | 6188 | 31% | 59% | 1.0% | 8% |
| Static | (a) | 156→156, 1107→1116, 33→5, 32→37 | 5,271,375 | 219.6 | 6,241,735 | 37.2 | 7388 | 37% | 56% | 0.9% | 7% |
| Static | (b) | 1250→1265, 33→5, 32→37 | 5,269,898 | 219.6 | 6,239,946 | 37.1 | 7860 | 37% | 56% | 0.9% | 7% |

Per step (24 MHz). In the last column, `name=C:N` gives the cycles `name` cost **in total**
over its `N` calls in that step, not per call; `meter_primitives.csv` has the per-call figures.

| Profile | Carr. | Step | in→out B | Cycles | Spread | Stack B | Primitives (cycles:calls) |
|---|---|---:|---|---:|---:|---:|---|
| Standard | (a) | 0 | 156→156 | 339,308 | 0 | 2324 | p256_valid=1,664:1 p256_public=307,627:1 |
| Standard | (a) | 2 | 2291→2204 | 5,671,293 | 33 | 7388 | kem_encaps=1,278,613:2 kem_decaps=1,301,148:1 p256_ecdh=2,627,628:3 |
| Standard | (a) | 4 | 33→5 | 1,246 | 0 | 192 |  |
| Standard | (a) | 6 | 32→37 | 48,069 | 0 | 1192 | gcm=47,541:2 |
| Standard | (b) | 0 | 2434→2353 | 5,999,850 | 33 | 7860 | kem_encaps=1,267,405:2 kem_decaps=1,301,073:1 p256_valid=1,648:1 p256_public=307,627:1 p256_ecdh=2,627,628:3 |
| Standard | (b) | 2 | 33→5 | 1,246 | 0 | 192 |  |
| Standard | (b) | 4 | 32→37 | 48,069 | 0 | 1192 | gcm=47,541:2 |
| Compact | (a) | 0 | 156→156 | 339,313 | 0 | 2324 | p256_valid=1,664:1 p256_public=307,627:1 |
| Compact | (a) | 2 | 1907→1884 | 5,373,986 | 34 | 7388 | kem_encaps=1,001,827:2 kem_decaps=1,323,142:1 p256_ecdh=2,627,628:3 |
| Compact | (a) | 4 | 33→5 | 1,246 | 0 | 192 |  |
| Compact | (a) | 6 | 32→37 | 48,069 | 0 | 1192 | gcm=47,541:2 |
| Compact | (b) | 0 | 2050→2033 | 5,691,746 | 33 | 7860 | kem_encaps=1,001,923:2 kem_decaps=1,301,065:1 p256_valid=1,648:1 p256_public=307,627:1 p256_ecdh=2,627,628:3 |
| Compact | (b) | 2 | 33→5 | 1,246 | 0 | 192 |  |
| Compact | (b) | 4 | 32→37 | 48,069 | 0 | 1192 | gcm=47,541:2 |
| Light | (a) | 0 | 156→156 | 339,316 | 0 | 2324 | p256_valid=1,664:1 p256_public=307,627:1 |
| Light | (a) | 2 | 1587→1564 | 4,547,818 | 33 | 5716 | kem_encaps=746,224:2 kem_decaps=791,455:1 p256_ecdh=2,627,628:3 |
| Light | (a) | 4 | 33→5 | 1,246 | 0 | 192 |  |
| Light | (a) | 6 | 32→37 | 48,069 | 0 | 1192 | gcm=47,541:2 |
| Light | (b) | 0 | 1730→1713 | 4,887,909 | 0 | 6188 | kem_encaps=746,279:2 kem_decaps=791,861:1 p256_valid=1,648:1 p256_public=307,627:1 p256_ecdh=2,627,628:3 |
| Light | (b) | 2 | 33→5 | 1,246 | 0 | 192 |  |
| Light | (b) | 4 | 32→37 | 48,069 | 0 | 1192 | gcm=47,541:2 |
| Static | (a) | 0 | 156→156 | 339,316 | 0 | 2324 | p256_valid=1,664:1 p256_public=307,627:1 |
| Static | (a) | 2 | 1107→1116 | 4,882,744 | 0 | 7388 | kem_encaps=629,643:1 kem_decaps=1,302,778:1 p256_ecdh=2,627,628:3 |
| Static | (a) | 4 | 33→5 | 1,246 | 0 | 192 |  |
| Static | (a) | 6 | 32→37 | 48,069 | 0 | 1192 | gcm=47,541:2 |
| Static | (b) | 0 | 1250→1265 | 5,220,583 | 32 | 7860 | kem_encaps=628,993:1 kem_decaps=1,301,264:1 p256_valid=1,648:1 p256_public=307,627:1 p256_ecdh=2,627,628:3 |
| Static | (b) | 2 | 33→5 | 1,246 | 0 | 192 |  |
| Static | (b) | 4 | 32→37 | 48,069 | 0 | 1192 | gcm=47,541:2 |

## Primitives (10 runs each)

| Primitive | min @24 MHz | max | avg | ms @24 MHz | avg @168 MHz | ms @168 MHz | Stack B |
|---|---:|---:|---:|---:|---:|---:|---:|
| mlkem768_keygen | 626,530 | 638,204 | 629,089 | 26.21 | 837,589 | 4.99 | 5156 |
| mlkem768_encaps | 628,245 | 628,279 | 628,248 | 26.18 | 837,262 | 4.98 | 2868 |
| mlkem768_decaps_seed | 1,301,463 | 1,301,496 | 1,301,466 | 54.23 | 1,723,741 | 10.26 | 6540 |
| mlkem512_keygen | 383,612 | 384,479 | 383,932 | 16.00 | 514,079 | 3.06 | 3868 |
| mlkem512_encaps | 372,881 | 372,915 | 372,884 | 15.54 | 496,688 | 2.96 | 2324 |
| mlkem512_decaps_seed | 792,001 | 792,001 | 792,001 | 33.00 | 1,049,948 | 6.25 | 4804 |
| p256_valid | 1,680 | 1,680 | 1,680 | 0.07 | 1,952 | 0.01 | 340 |
| p256_public | 307,667 | 307,667 | 307,667 | 12.82 | 339,559 | 2.02 | 1692 |
| p256_ecdh | 875,905 | 875,906 | 875,905 | 36.50 | 972,246 | 5.79 | 1684 |
| gcm_enc_16B | 22,086 | 22,086 | 22,086 | 0.92 | 25,390 | 0.15 | 1032 |
| gcm_enc_64B | 29,145 | 29,145 | 29,145 | 1.21 | 33,090 | 0.20 | 1032 |
| gcm_enc_1024B | 208,110 | 208,110 | 208,110 | 8.67 | 231,330 | 1.38 | 1032 |
| sha256_1024B | 65,204 | 65,209 | 65,204 | 2.72 | 66,836 | 0.40 | 544 |
| hkdf_extract_expand | 43,591 | 43,591 | 43,591 | 1.82 | 44,925 | 0.27 | 976 |

## Footprint (from `build/m4fstack/qhls_m4_24.map`)

| Component | Flash B | Static RAM B |
|---|---:|---:|
| Q-HLS state machine (qhls.c) | 8,671 | 0 |
| SHA-256 / HMAC / HKDF (sha256.c) | 3,636 | 0 |
| backend glue + GCM (qhls_crypto_m4.c) | 1,620 | 56 |
| ML-KEM-768 (pqm4) | 12,668 | 0 |
| ML-KEM-512 (pqm4) | 12,716 | 0 |
| Keccak / FIPS 202 (pqm4) | 9,404 | 0 |
| AES-256 fixsliced (pqm4) | 5,772 | 0 |
| GHASH ctmul (BearSSL) | 908 | 0 |
| P-256 (P256-Cortex-M4) | 5,836 | 0 |
| libc / libgcc (memcpy etc.) | 1,612 | 0 |
| harness: main, vectors, HAL, libopencm3 | 553,388 | 23,263 |
| **meter total (all but the harness)** | **62,843** | **56** |
