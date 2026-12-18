# Key-storage variants on the STM32F407: load, per-association and primitive cost, 24 and 168 MHz

Source: `results/raw/m4/keystore_24.log` and `results/raw/m4/keystore_168.log`.

## results/raw/m4/keystore_24.log (24MHz)

Loading the meter's own static bundle at boot (ML-KEM-768 key in these vectors; cycles, stack B):

| Form | cycles | stack |
|---|---:|---:|
| seed (re-expand per use) | 1,021,764 | 6,428 |
| expanded, RAM cache | 1,098,106 | 3,948 |
| expanded, provisioned (flash) | 488,386 | 1,788 |
| expanded + 7.3 check per use | 488,386 | 1,788 |

Meter cycles per association (all APDU steps of the replayed vector), ML-KEM decaps part, peak stack:

| Profile | Carr. | seed (re-expand per use) | expanded, RAM cache | expanded, provisioned (flash) | expanded + 7.3 check per use | saving (expanded vs seed) |
|---|---|---:|---:|---:|---:|---:|
| 01 | a | 6.06 M (dec 1.30 M), 7,388 B | 5.43 M (dec 0.67 M), 3,764 B | 5.43 M (dec 0.67 M), 3,764 B | 5.53 M (dec 0.67 M), 3,764 B | 0.63 M (10.3 %) |
| 01 | b | 6.05 M (dec 1.30 M), 7,860 B | 5.42 M (dec 0.67 M), 4,236 B | 5.42 M (dec 0.67 M), 4,236 B | 5.52 M (dec 0.67 M), 4,236 B | 0.63 M (10.4 %) |
| 02 | a | 5.76 M (dec 1.32 M), 7,500 B | 5.12 M (dec 0.69 M), 3,764 B | 5.12 M (dec 0.69 M), 3,764 B | 5.22 M (dec 0.69 M), 3,764 B | 0.64 M (11.1 %) |
| 02 | b | 5.74 M (dec 1.30 M), 7,860 B | 5.11 M (dec 0.67 M), 4,236 B | 5.11 M (dec 0.67 M), 4,236 B | 5.21 M (dec 0.67 M), 4,236 B | 0.63 M (10.9 %) |
| 03 | a | 4.94 M (dec 0.79 M), 5,716 B | 4.55 M (dec 0.41 M), 3,252 B | 4.55 M (dec 0.41 M), 3,252 B | 4.62 M (dec 0.41 M), 3,252 B | 0.38 M (7.8 %) |
| 03 | b | 4.94 M (dec 0.79 M), 6,188 B | 4.55 M (dec 0.41 M), 3,724 B | 4.55 M (dec 0.41 M), 3,724 B | 4.62 M (dec 0.41 M), 3,724 B | 0.38 M (7.8 %) |
| 04 | a | 5.27 M (dec 1.30 M), 7,388 B | 4.64 M (dec 0.68 M), 3,764 B | 4.64 M (dec 0.68 M), 3,764 B | 4.74 M (dec 0.68 M), 3,764 B | 0.63 M (11.9 %) |
| 04 | b | 5.27 M (dec 1.30 M), 7,860 B | 4.64 M (dec 0.67 M), 4,236 B | 4.64 M (dec 0.67 M), 4,236 B | 4.74 M (dec 0.67 M), 4,348 B | 0.63 M (11.9 %) |

Primitives (mean cycles, stack B):

| Primitive | cycles | stack |
|---|---:|---:|
| mlkem768_keygen | 629,091 | 5,156 |
| mlkem768_decaps_seed | 1,301,458 | 6,476 |
| mlkem512_keygen | 383,937 | 3,868 |
| mlkem512_decaps_seed | 792,003 | 4,860 |
| hkdf_extract_expand | 43,592 | 976 |
| mlkem768_expand | 610,065 | 3,948 |
| mlkem768_decaps_dk | 674,375 | 2,852 |
| mlkem768_dk_check | 95,893 | 368 |
| mlkem512_expand | 372,664 | 3,044 |
| mlkem512_decaps_dk | 407,785 | 2,340 |
| mlkem512_dk_check | 64,276 | 368 |

## results/raw/m4/keystore_168.log (168MHz)

Loading the meter's own static bundle at boot (ML-KEM-768 key in these vectors; cycles, stack B):

| Form | cycles | stack |
|---|---:|---:|
| seed (re-expand per use) | 1,263,338 | 6,428 |
| expanded, RAM cache | 1,379,775 | 3,948 |
| expanded, provisioned (flash) | 562,734 | 1,788 |
| expanded + 7.3 check per use | 562,734 | 1,788 |

Meter cycles per association (all APDU steps of the replayed vector), ML-KEM decaps part, peak stack:

| Profile | Carr. | seed (re-expand per use) | expanded, RAM cache | expanded, provisioned (flash) | expanded + 7.3 check per use | saving (expanded vs seed) |
|---|---|---:|---:|---:|---:|---:|
| 01 | a | 7.25 M (dec 1.72 M), 7,388 B | 6.42 M (dec 0.89 M), 3,764 B | 6.42 M (dec 0.89 M), 3,764 B | 6.55 M (dec 0.89 M), 3,764 B | 0.83 M (11.5 %) |
| 01 | b | 7.23 M (dec 1.72 M), 7,860 B | 6.40 M (dec 0.89 M), 4,236 B | 6.40 M (dec 0.89 M), 4,236 B | 6.54 M (dec 0.89 M), 4,236 B | 0.83 M (11.5 %) |
| 02 | a | 6.87 M (dec 1.75 M), 7,388 B | 6.02 M (dec 0.90 M), 3,764 B | 6.02 M (dec 0.90 M), 3,764 B | 6.15 M (dec 0.90 M), 3,764 B | 0.85 M (12.4 %) |
| 02 | b | 6.84 M (dec 1.72 M), 7,860 B | 6.00 M (dec 0.89 M), 4,236 B | 6.00 M (dec 0.89 M), 4,236 B | 6.14 M (dec 0.89 M), 4,236 B | 0.83 M (12.2 %) |
| 03 | a | 5.78 M (dec 1.05 M), 5,716 B | 5.27 M (dec 0.54 M), 3,252 B | 5.27 M (dec 0.54 M), 3,252 B | 5.36 M (dec 0.54 M), 3,252 B | 0.51 M (8.9 %) |
| 03 | b | 5.78 M (dec 1.05 M), 6,188 B | 5.27 M (dec 0.54 M), 3,724 B | 5.27 M (dec 0.54 M), 3,724 B | 5.36 M (dec 0.54 M), 3,724 B | 0.51 M (8.9 %) |
| 04 | a | 6.24 M (dec 1.72 M), 7,388 B | 5.40 M (dec 0.89 M), 3,764 B | 5.40 M (dec 0.89 M), 3,764 B | 5.54 M (dec 0.89 M), 3,764 B | 0.83 M (13.4 %) |
| 04 | b | 6.24 M (dec 1.72 M), 7,860 B | 5.40 M (dec 0.89 M), 4,236 B | 5.40 M (dec 0.89 M), 4,236 B | 5.54 M (dec 0.89 M), 4,236 B | 0.83 M (13.4 %) |

Primitives (mean cycles, stack B):

| Primitive | cycles | stack |
|---|---:|---:|
| mlkem768_keygen | 837,328 | 5,268 |
| mlkem768_decaps_seed | 1,723,045 | 6,588 |
| mlkem512_keygen | 513,953 | 3,868 |
| mlkem512_decaps_seed | 1,049,655 | 4,916 |
| hkdf_extract_expand | 44,961 | 976 |
| mlkem768_expand | 817,429 | 4,004 |
| mlkem768_decaps_dk | 888,672 | 2,964 |
| mlkem768_dk_check | 135,994 | 368 |
| mlkem512_expand | 502,662 | 3,156 |
| mlkem512_decaps_dk | 535,505 | 2,340 |
| mlkem512_dk_check | 91,068 | 368 |

