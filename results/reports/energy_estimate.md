# E5 energy estimate: STM32F407 Gurux Q-HLS meter (datasheet currents x measured times)

Source: `results/raw/board/sweep1/` and `results/raw/board/drbg1/` (UART burst records).

Times, per association, from the board's UART burst records (cycle counter) matched to the frame log:  
  t_awake  first SNRM byte in .. last byte of the GET response out (the protected GET ends the measured session)  
  t_meter  sum of the meter's turnaround gaps in that span (last byte of a request in .. first byte of the reply out):  
           the meter computing (Gurux + Q-HLS + crypto)  
  bytes    bytes on the line in that span (per-byte UART handling, below)  
Currents: STM32F405/407 datasheet DS8626 Rev 12 (_downloads/ds8626), typical, TA = 25 C, VDD = 3.3 V:  
  Run, code in flash, ART on, all peripherals disabled (Table 20): 168 MHz 40 mA, 25 MHz 6 mA (24 MHz: the 25 MHz row)  
  Sleep, all peripherals disabled (Table 22): 168 MHz 12 mA, 25 MHz 2 mA  
  Peripherals clocked (Table 28, uA/MHz of the bus clock): GPIOA 2.70 and RNG 1.50 (HCLK), USART2 2.69 and PWR 1.00 (APB1)  
  Main PLL (Table 36, VDD + VDDA, linear between VCO 100 MHz 0.45 mA and 432 MHz 1.00 mA): added at 24 MHz only (VCO  
  192 MHz), because Tables 20/22 have the PLL on above 25 MHz only. The HSE oscillator is not included (Tables 20/22 use  
  an external clock; Rev 12 gives no HSE oscillator current). Board items (LEDs, ST-LINK, line interface) are not included.  
Scenarios:  
  A (as built): the firmware polls; Run current for all of t_awake.  
  B (sleep between bytes, WFI): Run current while computing (t_meter) and for per-byte UART handling (bytes x  
    BYTE_CYCLES = 100, an assumption: interrupt entry/exit, ring buffer, TX by interrupt), Sleep current otherwise.  
  Increment: the energy computing adds over sleeping, (I_run - I_sleep) x t_active: what the protocol itself costs a meter  
    that is awake anyway (mains meter).  
  The DRBG firmware (drbg1) also reseeds after the disconnect, outside the measured span: 129k cycles at 24 MHz, i.e.  
    5.4 ms and an increment of about 0.07 mJ per association, not in the table.

- 24 MHz: I_run = 6.75 mA, I_sleep = 2.75 mA (peripherals 0.145 mA, PLL 0.60 mA); P_run = 22.3 mW, P_sleep = 9.1 mW
- 168 MHz: I_run = 40.86 mA, I_sleep = 12.86 mA (peripherals 0.861 mA, PLL 0.00 mA); P_run = 134.8 mW, P_sleep = 42.4 mW

Energy per association in mJ (median over the runs); t in s.

| Configuration | Design | n | t_awake | t_meter | bytes | A: polling | B: sleep between bytes | increment over sleep | B relative to HLS-GMAC |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| sweep1/168MHz_19200_512 | Standard (a) | 10 | 3.012 | 0.047 | 5272 | 406.1 | 132.4 | 4.61 | 9.2x |
| sweep1/168MHz_19200_512 | Standard (b) | 10 | 2.974 | 0.047 | 5224 | 401.0 | 130.8 | 4.60 | 9.1x |
| sweep1/168MHz_19200_512 | Compact (a) | 10 | 2.584 | 0.044 | 4528 | 348.4 | 114.0 | 4.34 | 8.0x |
| sweep1/168MHz_19200_512 | Compact (b) | 10 | 2.576 | 0.044 | 4500 | 347.3 | 113.7 | 4.34 | 7.9x |
| sweep1/168MHz_19200_512 | Light (a) | 10 | 2.244 | 0.038 | 3888 | 302.5 | 98.9 | 3.71 | 6.9x |
| sweep1/168MHz_19200_512 | Light (b) | 10 | 2.210 | 0.038 | 3840 | 298.1 | 97.5 | 3.70 | 6.8x |
| sweep1/168MHz_19200_512 | Static (a) | 10 | 1.712 | 0.040 | 2920 | 230.9 | 76.6 | 3.89 | 5.3x |
| sweep1/168MHz_19200_512 | Static (b) | 10 | 1.679 | 0.040 | 2872 | 226.4 | 75.1 | 3.88 | 5.2x |
| sweep1/168MHz_19200_512 | HLS-GMAC | 10 | 0.326 | 0.005 | 536 | 43.9 | 14.3 | 0.51 | 1.0x |
| sweep1/168MHz_9600_128 | Standard (a) | 10 | 7.346 | 0.048 | 5805 | 990.6 | 316.5 | 4.77 | 12.1x |
| sweep1/168MHz_9600_128 | Standard (b) | 10 | 7.313 | 0.048 | 5777 | 986.1 | 315.1 | 4.77 | 12.1x |
| sweep1/168MHz_9600_128 | Compact (a) | 10 | 6.347 | 0.045 | 5001 | 855.8 | 273.8 | 4.47 | 10.5x |
| sweep1/168MHz_9600_128 | Compact (b) | 10 | 6.330 | 0.045 | 4973 | 853.6 | 273.1 | 4.47 | 10.5x |
| sweep1/168MHz_9600_128 | Light (a) | 10 | 5.415 | 0.039 | 4261 | 730.1 | 233.6 | 3.81 | 9.0x |
| sweep1/168MHz_9600_128 | Light (b) | 10 | 5.331 | 0.039 | 4213 | 718.9 | 230.1 | 3.80 | 8.8x |
| sweep1/168MHz_9600_128 | Static (a) | 10 | 4.016 | 0.041 | 3173 | 541.5 | 174.4 | 3.95 | 6.7x |
| sweep1/168MHz_9600_128 | Static (b) | 10 | 4.016 | 0.041 | 3145 | 541.5 | 174.4 | 3.95 | 6.7x |
| sweep1/168MHz_9600_128 | HLS-GMAC | 10 | 0.602 | 0.005 | 509 | 81.2 | 26.1 | 0.50 | 1.0x |
| sweep1/24MHz_19200_128 | Standard (a) | 10 | 3.939 | 0.289 | 5805 | 87.7 | 39.8 | 4.13 | 11.3x |
| sweep1/24MHz_19200_128 | Standard (b) | 10 | 3.922 | 0.289 | 5777 | 87.3 | 39.7 | 4.13 | 11.3x |
| sweep1/24MHz_19200_128 | Compact (a) | 10 | 3.424 | 0.273 | 5001 | 76.2 | 34.9 | 3.88 | 9.9x |
| sweep1/24MHz_19200_128 | Compact (b) | 10 | 3.416 | 0.273 | 4973 | 76.1 | 34.9 | 3.88 | 9.9x |
| sweep1/24MHz_19200_128 | Light (a) | 10 | 2.926 | 0.235 | 4261 | 65.2 | 29.9 | 3.34 | 8.5x |
| sweep1/24MHz_19200_128 | Light (b) | 10 | 2.893 | 0.235 | 4213 | 64.4 | 29.6 | 3.34 | 8.4x |
| sweep1/24MHz_19200_128 | Static (a) | 10 | 2.246 | 0.247 | 3173 | 50.0 | 23.8 | 3.43 | 6.8x |
| sweep1/24MHz_19200_128 | Static (b) | 10 | 2.254 | 0.247 | 3145 | 50.2 | 23.9 | 3.43 | 6.8x |
| sweep1/24MHz_19200_128 | HLS-GMAC | 10 | 0.334 | 0.035 | 509 | 7.4 | 3.5 | 0.49 | 1.0x |
| sweep1/24MHz_19200_512 | Standard (a) | 10 | 3.254 | 0.280 | 5272 | 72.5 | 33.5 | 3.99 | 9.1x |
| sweep1/24MHz_19200_512 | Standard (b) | 10 | 3.200 | 0.280 | 5224 | 71.3 | 33.0 | 3.98 | 9.0x |
| sweep1/24MHz_19200_512 | Compact (a) | 10 | 2.810 | 0.266 | 4528 | 62.6 | 29.2 | 3.76 | 8.0x |
| sweep1/24MHz_19200_512 | Compact (b) | 10 | 2.798 | 0.266 | 4500 | 62.3 | 29.1 | 3.76 | 7.9x |
| sweep1/24MHz_19200_512 | Light (a) | 10 | 2.436 | 0.230 | 3888 | 54.3 | 25.3 | 3.25 | 6.9x |
| sweep1/24MHz_19200_512 | Light (b) | 10 | 2.403 | 0.230 | 3840 | 53.5 | 25.0 | 3.25 | 6.8x |
| sweep1/24MHz_19200_512 | Static (a) | 10 | 1.914 | 0.244 | 2920 | 42.6 | 20.7 | 3.38 | 5.6x |
| sweep1/24MHz_19200_512 | Static (b) | 10 | 1.880 | 0.243 | 2872 | 41.9 | 20.4 | 3.37 | 5.6x |
| sweep1/24MHz_19200_512 | HLS-GMAC | 10 | 0.351 | 0.035 | 536 | 7.8 | 3.7 | 0.49 | 1.0x |
| sweep1/24MHz_9600_128 | Standard (a) | 10 | 7.573 | 0.289 | 5805 | 168.6 | 72.8 | 4.13 | 11.8x |
| sweep1/24MHz_9600_128 | Standard (b) | 10 | 7.539 | 0.289 | 5777 | 167.9 | 72.5 | 4.13 | 11.7x |
| sweep1/24MHz_9600_128 | Compact (a) | 10 | 6.574 | 0.273 | 5001 | 146.4 | 63.5 | 3.88 | 10.3x |
| sweep1/24MHz_9600_128 | Compact (b) | 10 | 6.540 | 0.273 | 4973 | 145.6 | 63.2 | 3.88 | 10.2x |
| sweep1/24MHz_9600_128 | Light (a) | 10 | 5.608 | 0.235 | 4261 | 124.9 | 54.2 | 3.34 | 8.8x |
| sweep1/24MHz_9600_128 | Light (b) | 10 | 5.525 | 0.235 | 4213 | 123.0 | 53.4 | 3.34 | 8.7x |
| sweep1/24MHz_9600_128 | Static (a) | 10 | 4.242 | 0.247 | 3173 | 94.5 | 41.9 | 3.43 | 6.8x |
| sweep1/24MHz_9600_128 | Static (b) | 10 | 4.226 | 0.247 | 3145 | 94.1 | 41.7 | 3.43 | 6.8x |
| sweep1/24MHz_9600_128 | HLS-GMAC | 10 | 0.627 | 0.035 | 509 | 14.0 | 6.2 | 0.49 | 1.0x |
| sweep1/24MHz_9600_512 | Standard (a) | 10 | 6.107 | 0.280 | 5272 | 136.0 | 59.4 | 3.99 | 9.2x |
| sweep1/24MHz_9600_512 | Standard (b) | 10 | 6.041 | 0.280 | 5224 | 134.5 | 58.8 | 3.98 | 9.1x |
| sweep1/24MHz_9600_512 | Compact (a) | 10 | 5.258 | 0.266 | 4528 | 117.1 | 51.4 | 3.76 | 7.9x |
| sweep1/24MHz_9600_512 | Compact (b) | 10 | 5.242 | 0.266 | 4500 | 116.7 | 51.3 | 3.76 | 7.9x |
| sweep1/24MHz_9600_512 | Light (a) | 10 | 4.559 | 0.230 | 3888 | 101.5 | 44.6 | 3.25 | 6.9x |
| sweep1/24MHz_9600_512 | Light (b) | 10 | 4.492 | 0.230 | 3840 | 100.0 | 44.0 | 3.25 | 6.8x |
| sweep1/24MHz_9600_512 | Static (a) | 10 | 3.510 | 0.244 | 2920 | 78.2 | 35.2 | 3.38 | 5.4x |
| sweep1/24MHz_9600_512 | Static (b) | 10 | 3.427 | 0.243 | 2872 | 76.3 | 34.4 | 3.37 | 5.3x |
| sweep1/24MHz_9600_512 | HLS-GMAC | 10 | 0.660 | 0.035 | 536 | 14.7 | 6.5 | 0.49 | 1.0x |
| drbg1/24MHz_9600_512 | Standard (a) | 10 | 6.107 | 0.284 | 5272 | 136.0 | 59.4 | 4.04 | 9.2x |
| drbg1/24MHz_9600_512 | Standard (b) | 10 | 6.041 | 0.284 | 5224 | 134.5 | 58.8 | 4.03 | 9.1x |
| drbg1/24MHz_9600_512 | Compact (a) | 10 | 5.258 | 0.270 | 4528 | 117.1 | 51.5 | 3.81 | 7.9x |
| drbg1/24MHz_9600_512 | Compact (b) | 10 | 5.242 | 0.270 | 4500 | 116.7 | 51.3 | 3.81 | 7.9x |
| drbg1/24MHz_9600_512 | Light (a) | 10 | 4.559 | 0.234 | 3888 | 101.5 | 44.6 | 3.30 | 6.9x |
| drbg1/24MHz_9600_512 | Light (b) | 10 | 4.492 | 0.234 | 3840 | 100.0 | 44.0 | 3.29 | 6.8x |
| drbg1/24MHz_9600_512 | Static (a) | 10 | 3.510 | 0.246 | 2920 | 78.2 | 35.2 | 3.41 | 5.4x |
| drbg1/24MHz_9600_512 | Static (b) | 10 | 3.427 | 0.246 | 2872 | 76.3 | 34.5 | 3.41 | 5.3x |
| drbg1/24MHz_9600_512 | HLS-GMAC | 10 | 0.660 | 0.036 | 536 | 14.7 | 6.5 | 0.50 | 1.0x |
