# Speed

How long onecrypto takes for 134 operations, next to other Go libraries doing the same work.

| | faster | tie | slower | unclear |
|---|---:|---:|---:|---:|
| Everything in pure Go | 40 | 70 | 19 | 5 |
| Default build | 45 | 28 | 59 | 2 |

onecrypto has no assembly of its own. Some of the other libraries do, golang.org/x/crypto and cloudflare/circl above all,
and in a default build they are faster at ciphers, curves and post-quantum algorithms. If those are all you need and speed
matters most, use them. Formats such as CMS and OpenPGP get their speed mostly from the standard library, on both sides.

## How it was measured

- Go 1.27.5 on an AMD Ryzen 9 7950X3D under Linux, with four cores, in December 2026.
- **Other jobs were running on the machine.** So the two libraries took turns in every round, and the figures are medians
  of five rounds of half a second each, three for the operations on 1 GiB.
- **Tie** means that the difference is no larger than the spread between rounds. **Unclear** means that the rounds
  disagreed about who was faster.
- Ratio is our time divided by theirs: below 1, onecrypto is faster.
- "Pure Go" is built with `-tags purego`, which turns assembly off on both sides, in the standard library too. Times under
  "Ours" and "Theirs" are from that build, so a default build is faster than they say.
- Before anything is timed, a test checks that both sides do the same work. Where that is not quite possible, a comment
  beside the benchmark says how they differ.

The benchmarks are in [bench](../bench), with the versions compared in its `go.mod`. To run them:
`cd bench && go run ./cmd/compare`.

## Where onecrypto is slower in pure Go

| Operation | Reason |
|---|---|
| Signing CMS messages and creating time-stamps with P-256 | Each signature is checked before it is given out, so that a faulty key or device cannot release a bad one. For P-256 the check costs more than the signature. |
| Decrypting old OpenPGP data (version 1) with RSA | Done in constant time, whatever the padding looks like. |
| A new Camellia key | The key schedule runs in constant time, without lookup tables. |
| Small OpenPGP messages with Curve25519 | Likely: Curve25519 comes from the standard library. |
| LMS signing | Likely: Less of the key tree is kept in memory, so leaves are computed again. The two libraries also differ in what they store, so this row is not like for like. |
| Parsing a certificate | Likely: Every element is kept as it was read, which `crypto/x509` does not do. |
| Path validation | Likely: More rules are checked, and each is reported. |
| Verifying a time-stamp | Likely: The result is a full report; the other library parses the response. |
| ChaCha20-Poly1305 with 1 MiB | Likely: Plain Go loops. |

Reasons marked "likely" were not profiled.

## All results

### CMS and S/MIME

| Operation | Compared with | Ours | Theirs | Ratio | Result | Ratio, default build | Result, default build |
|---|---|---:|---:|---:|---|---:|---|
| CMS RSA-2048 sign, 4 KiB | digitorus/pkcs7 | 1.65 ms | 1.39 ms | 1.18 | unclear | 1.01 | tie |
| CMS RSA-2048 sign, 4 KiB | smallstep/pkcs7 | 1.65 ms | 1.45 ms | 1.14 | tie | 1.08 | tie |
| CMS RSA-2048 verify, 4 KiB | digitorus/pkcs7 | 125.56 us | 141.96 us | 0.88 | tie | 0.93 | tie |
| CMS RSA-2048 verify, 4 KiB | smallstep/pkcs7 | 125.56 us | 132.93 us | 0.94 | tie | 0.98 | tie |
| CMS P-256 sign, 4 KiB | digitorus/pkcs7 | 302.66 us | 107.37 us | 2.82 | slower | 2.38 | slower |
| CMS P-256 sign, 4 KiB | smallstep/pkcs7 | 302.66 us | 110.08 us | 2.75 | slower | 2.70 | slower |
| CMS P-256 verify, 4 KiB | digitorus/pkcs7 | 254.11 us | 233.99 us | 1.09 | tie | 0.91 | tie |
| CMS P-256 verify, 4 KiB | smallstep/pkcs7 | 254.11 us | 234.86 us | 1.08 | tie | 0.96 | tie |
| CMS RSA-2048 encrypt, 4 KiB | digitorus/pkcs7 | 120.83 us | 95.41 us | 1.27 | tie | 1.34 | slower |
| CMS RSA-2048 encrypt, 4 KiB | smallstep/pkcs7 | 120.83 us | 88.33 us | 1.37 | tie | 1.45 | slower |
| CMS RSA-2048 decrypt, 4 KiB | digitorus/pkcs7 | 1.57 ms | 1.36 ms | 1.16 | tie | 1.12 | tie |
| CMS RSA-2048 decrypt, 4 KiB | smallstep/pkcs7 | 1.57 ms | 1.52 ms | 1.03 | tie | 1.10 | tie |
| CMS RSA-2048 sign, 16 MiB | digitorus/pkcs7 | 76.82 ms | 74.53 ms | 1.03 | tie | 1.41 | slower |
| CMS RSA-2048 sign, 16 MiB | smallstep/pkcs7 | 76.82 ms | 75.72 ms | 1.01 | tie | 1.42 | slower |
| CMS RSA-2048 verify, 16 MiB | digitorus/pkcs7 | 65.19 ms | 81.52 ms | 0.80 | faster | 0.38 | faster |
| CMS RSA-2048 verify, 16 MiB | smallstep/pkcs7 | 65.19 ms | 78.37 ms | 0.83 | faster | 0.35 | faster |
| CMS P-256 sign, 16 MiB | digitorus/pkcs7 | 73.36 ms | 69.65 ms | 1.05 | tie | 1.31 | slower |
| CMS P-256 sign, 16 MiB | smallstep/pkcs7 | 73.36 ms | 69.70 ms | 1.05 | tie | 1.33 | slower |
| CMS P-256 verify, 16 MiB | digitorus/pkcs7 | 58.63 ms | 77.51 ms | 0.76 | faster | 0.43 | faster |
| CMS P-256 verify, 16 MiB | smallstep/pkcs7 | 58.63 ms | 74.14 ms | 0.79 | faster | 0.40 | faster |
| CMS RSA-2048 encrypt, 16 MiB | digitorus/pkcs7 | 91.13 ms | 101.05 ms | 0.90 | tie | 0.71 | faster |
| CMS RSA-2048 encrypt, 16 MiB | smallstep/pkcs7 | 91.13 ms | 96.02 ms | 0.95 | tie | 0.75 | faster |
| CMS RSA-2048 decrypt, 16 MiB | digitorus/pkcs7 | 81.86 ms | 92.53 ms | 0.88 | tie | 0.64 | faster |
| CMS RSA-2048 decrypt, 16 MiB | smallstep/pkcs7 | 81.86 ms | 85.69 ms | 0.96 | tie | 0.64 | faster |
| Time-stamp respond | digitorus/timestamp | 292.24 us | 103.55 us | 2.82 | slower | 2.08 | slower |
| Time-stamp verify | digitorus/timestamp | 265.66 us | 225.83 us | 1.18 | slower | 1.30 | slower |

### OpenPGP

| Operation | Compared with | Ours | Theirs | Ratio | Result | Ratio, default build | Result, default build |
|---|---|---:|---:|---:|---|---:|---|
| OpenPGP Curve25519 sign, 4 KiB | ProtonMail/go-crypto | 50.62 us | 42.22 us | 1.20 | slower | 1.15 | tie |
| OpenPGP Curve25519 verify, 4 KiB | ProtonMail/go-crypto | 82.46 us | 71.89 us | 1.15 | slower | 1.14 | tie |
| OpenPGP Curve25519 version 1 encrypt, 4 KiB | ProtonMail/go-crypto | 149.99 us | 127.62 us | 1.18 | slower | 1.60 | slower |
| OpenPGP Curve25519 version 1 decrypt, 4 KiB | ProtonMail/go-crypto | 107.92 us | 93.96 us | 1.15 | tie | 1.66 | slower |
| OpenPGP Curve25519 version 2 encrypt, 4 KiB | ProtonMail/go-crypto | 159.02 us | 139.96 us | 1.14 | tie | 1.37 | slower |
| OpenPGP Curve25519 version 2 decrypt, 4 KiB | ProtonMail/go-crypto | 124.85 us | 123.66 us | 1.01 | tie | 1.27 | slower |
| OpenPGP RSA-3072 sign, 4 KiB | ProtonMail/go-crypto | 4.46 ms | 4.17 ms | 1.07 | tie | 1.00 | tie |
| OpenPGP RSA-3072 verify, 4 KiB | ProtonMail/go-crypto | 176.44 us | 148.19 us | 1.19 | tie | 1.05 | tie |
| OpenPGP RSA-3072 version 1 encrypt, 4 KiB | ProtonMail/go-crypto | 214.61 us | 189.02 us | 1.14 | tie | 1.09 | tie |
| OpenPGP RSA-3072 version 1 decrypt, 4 KiB | ProtonMail/go-crypto | 12.34 ms | 3.99 ms | 3.09 | slower | 2.98 | slower |
| OpenPGP RSA-3072 version 2 encrypt, 4 KiB | ProtonMail/go-crypto | 231.08 us | 202.16 us | 1.14 | tie | 0.95 | tie |
| OpenPGP RSA-3072 version 2 decrypt, 4 KiB | ProtonMail/go-crypto | 4.01 ms | 3.96 ms | 1.01 | tie | 1.00 | tie |
| OpenPGP Curve25519 sign, 1 GiB | ProtonMail/go-crypto | 4.94 s | 5.01 s | 0.99 | tie | 1.00 | tie |
| OpenPGP Curve25519 verify, 1 GiB | ProtonMail/go-crypto | 5.11 s | 4.90 s | 1.04 | unclear | 1.00 | tie |
| OpenPGP Curve25519 version 1 encrypt, 1 GiB | ProtonMail/go-crypto | 10.26 s | 14.03 s | 0.73 | faster | 0.58 | faster |
| OpenPGP Curve25519 version 1 decrypt, 1 GiB | ProtonMail/go-crypto | 10.56 s | 10.67 s | 0.99 | tie | 0.67 | faster |
| OpenPGP Curve25519 version 2 encrypt, 1 GiB | ProtonMail/go-crypto | 8.88 s | 9.00 s | 0.99 | tie | 0.64 | faster |
| OpenPGP Curve25519 version 2 decrypt, 1 GiB | ProtonMail/go-crypto | 8.38 s | 9.02 s | 0.93 | tie | 0.59 | faster |

### Certificates and PKCS #12

| Operation | Compared with | Ours | Theirs | Ratio | Result | Ratio, default build | Result, default build |
|---|---|---:|---:|---:|---|---:|---|
| Certificate P-256 parse | crypto/x509 | 6.10 us | 4.16 us | 1.47 | slower | 1.38 | slower |
| Certificate P-256 validate | crypto/x509 | 331.42 us | 304.56 us | 1.09 | slower | 1.13 | slower |
| Certificate RSA-2048 parse | crypto/x509 | 6.42 us | 3.83 us | 1.67 | slower | 1.54 | slower |
| Certificate RSA-2048 validate | crypto/x509 | 126.92 us | 97.70 us | 1.30 | slower | 1.29 | slower |
| PKCS #12 read our file | go-pkcs12 | 459.92 ms | 478.15 ms | 0.96 | tie | 0.89 | faster |
| PKCS #12 read their file | go-pkcs12 | 3.45 ms | 3.59 ms | 0.96 | tie | 0.80 | faster |

### XML signatures and AdES

| Operation | Compared with | Ours | Theirs | Ratio | Result | Ratio, default build | Result, default build |
|---|---|---:|---:|---:|---|---:|---|
| XML signature sign, 712 B | russellhaering/goxmldsig | 2.30 ms | 2.10 ms | 1.10 | tie | 1.09 | tie |
| XML signature verify, 712 B | russellhaering/goxmldsig | 352.31 us | 582.94 us | 0.60 | faster | 0.56 | faster |
| XML signature sign, 13784 B | russellhaering/goxmldsig | 4.17 ms | 4.22 ms | 0.99 | tie | 0.84 | tie |
| XML signature verify, 13784 B | russellhaering/goxmldsig | 1.33 ms | 4.55 ms | 0.29 | faster | 0.22 | faster |
| XAdES sign | ryftcore/dss-go | 3.44 ms | 5.87 ms | 0.59 | faster | 0.52 | faster |
| XAdES verify | ryftcore/dss-go | 586.40 us | 4.30 ms | 0.14 | faster | 0.11 | faster |
| CAdES sign | ryftcore/dss-go | 1.94 ms | 1.98 ms | 0.98 | tie | 0.94 | tie |
| CAdES verify | ryftcore/dss-go | 415.37 us | 2.62 ms | 0.16 | faster | 0.11 | faster |

### age and minisign

| Operation | Compared with | Ours | Theirs | Ratio | Result | Ratio, default build | Result, default build |
|---|---|---:|---:|---:|---|---:|---|
| age encrypt, 4 KiB | filippo.io/age | 111.92 us | 206.06 us | 0.54 | faster | 0.56 | faster |
| age decrypt, 4 KiB | filippo.io/age | 94.09 us | 140.08 us | 0.67 | faster | 0.70 | faster |
| age encrypt, 16 MiB | filippo.io/age | 38.56 ms | 37.27 ms | 1.03 | tie | 3.13 | slower |
| age decrypt, 16 MiB | filippo.io/age | 33.69 ms | 36.75 ms | 0.92 | tie | 2.46 | slower |
| minisign sign, 4 KiB | jedisct1/go-minisign | 47.27 us | 53.22 us | 0.89 | tie | 0.99 | tie |
| minisign verify, 4 KiB | jedisct1/go-minisign | 105.91 us | 115.41 us | 0.92 | tie | 1.06 | tie |
| minisign sign, 16 MiB | jedisct1/go-minisign | 15.88 ms | 21.64 ms | 0.73 | faster | 1.18 | slower |
| minisign verify, 16 MiB | jedisct1/go-minisign | 17.45 ms | 20.92 ms | 0.83 | faster | 1.23 | slower |

### Post-quantum

| Operation | Compared with | Ours | Theirs | Ratio | Result | Ratio, default build | Result, default build |
|---|---|---:|---:|---:|---|---:|---|
| ML-DSA-44 newkey | cloudflare/circl | 83.93 us | 85.13 us | 0.99 | tie | 2.29 | slower |
| ML-DSA-44 sign | cloudflare/circl | 203.62 us | 224.24 us | 0.91 | faster | 2.64 | slower |
| ML-DSA-44 verify | cloudflare/circl | 28.25 us | 37.46 us | 0.75 | faster | 2.26 | slower |
| ML-DSA-65 newkey | cloudflare/circl | 135.19 us | 139.10 us | 0.97 | tie | 2.33 | slower |
| ML-DSA-65 sign | cloudflare/circl | 334.92 us | 354.25 us | 0.95 | tie | 3.10 | slower |
| ML-DSA-65 verify | cloudflare/circl | 37.83 us | 53.18 us | 0.71 | faster | 2.62 | slower |
| ML-DSA-87 newkey | cloudflare/circl | 209.43 us | 224.86 us | 0.93 | tie | 2.35 | slower |
| ML-DSA-87 sign | cloudflare/circl | 373.51 us | 395.81 us | 0.94 | tie | 3.03 | slower |
| ML-DSA-87 verify | cloudflare/circl | 53.87 us | 79.81 us | 0.68 | faster | 2.73 | slower |
| ML-KEM-512 newkey | cloudflare/circl | 20.42 us | 21.88 us | 0.93 | faster | 2.09 | slower |
| ML-KEM-512 encapsulate | cloudflare/circl | 17.99 us | 18.06 us | 1.00 | tie | 3.57 | slower |
| ML-KEM-512 decapsulate | cloudflare/circl | 27.24 us | 27.30 us | 1.00 | tie | 3.44 | slower |
| SLH-DSA-SHA2-128f sign | cloudflare/circl | 63.15 ms | 58.97 ms | 1.07 | tie | 1.08 | slower |
| SLH-DSA-SHA2-128f verify | cloudflare/circl | 3.66 ms | 3.50 ms | 1.05 | tie | 1.06 | slower |
| SLH-DSA-SHAKE-128f sign | cloudflare/circl | 39.21 ms | 41.47 ms | 0.95 | tie | 0.95 | tie |
| SLH-DSA-SHAKE-128f verify | cloudflare/circl | 2.52 ms | 2.55 ms | 0.99 | tie | 0.92 | unclear |
| SLH-DSA-SHA2-128s sign | cloudflare/circl | 1.25 s | 1.31 s | 0.95 | tie | 1.08 | slower |
| SLH-DSA-SHA2-128s verify | cloudflare/circl | 1.25 ms | 1.24 ms | 1.01 | tie | 1.11 | unclear |
| SLH-DSA-SHA2-256f sign | cloudflare/circl | 210.39 ms | 216.70 ms | 0.97 | tie | 1.11 | slower |
| SLH-DSA-SHA2-256f verify | cloudflare/circl | 6.23 ms | 5.61 ms | 1.11 | tie | 1.11 | slower |
| LMS sign h10 w8 | trailofbits/lms-go | 3.63 ms | 1.94 ms | 1.87 | slower | 1.44 | slower |
| LMS verify h10 w8 | trailofbits/lms-go | 1.23 ms | 2.10 ms | 0.59 | faster | 0.44 | faster |
| XMSS sign h10 | bwesterb/go-xmssmt | 2.23 ms | 21.18 ms | 0.11 | faster | 0.02 | faster |
| XMSS verify h10 | bwesterb/go-xmssmt | 888.15 us | 930.24 us | 0.95 | tie | 0.94 | tie |

### Ciphers

| Operation | Compared with | Ours | Theirs | Ratio | Result | Ratio, default build | Result, default build |
|---|---|---:|---:|---:|---|---:|---|
| ChaCha20-Poly1305 seal, 64 B | golang.org/x/crypto | 247.7 ns | 282.7 ns | 0.88 | faster | 1.85 | slower |
| ChaCha20-Poly1305 open, 64 B | golang.org/x/crypto | 237.0 ns | 288.4 ns | 0.82 | faster | 1.91 | slower |
| ChaCha20-Poly1305 seal, 1350 B | golang.org/x/crypto | 2.32 us | 2.27 us | 1.02 | tie | 4.47 | slower |
| ChaCha20-Poly1305 open, 1350 B | golang.org/x/crypto | 2.44 us | 2.26 us | 1.08 | tie | 4.49 | slower |
| ChaCha20-Poly1305 seal, 8 KiB | golang.org/x/crypto | 12.69 us | 12.27 us | 1.03 | tie | 5.59 | slower |
| ChaCha20-Poly1305 open, 8 KiB | golang.org/x/crypto | 12.93 us | 12.40 us | 1.04 | tie | 5.82 | slower |
| ChaCha20-Poly1305 seal, 1 MiB | golang.org/x/crypto | 1.62 ms | 1.51 ms | 1.07 | slower | 5.98 | slower |
| ChaCha20-Poly1305 open, 1 MiB | golang.org/x/crypto | 1.63 ms | 1.51 ms | 1.07 | slower | 5.94 | slower |
| OCB seal, 64 B | ProtonMail/go-crypto | 529.0 ns | 573.4 ns | 0.92 | faster | 0.61 | faster |
| OCB open, 64 B | ProtonMail/go-crypto | 549.5 ns | 570.1 ns | 0.96 | tie | 0.67 | faster |
| OCB seal, 1350 B | ProtonMail/go-crypto | 6.03 us | 6.29 us | 0.96 | tie | 0.59 | faster |
| OCB open, 1350 B | ProtonMail/go-crypto | 6.04 us | 6.35 us | 0.95 | tie | 0.57 | faster |
| OCB seal, 8 KiB | ProtonMail/go-crypto | 35.27 us | 37.15 us | 0.95 | tie | 0.59 | faster |
| OCB open, 8 KiB | ProtonMail/go-crypto | 34.99 us | 38.62 us | 0.91 | unclear | 0.58 | faster |
| OCB seal, 1 MiB | ProtonMail/go-crypto | 4.59 ms | 4.91 ms | 0.94 | tie | 0.61 | faster |
| OCB open, 1 MiB | ProtonMail/go-crypto | 4.50 ms | 4.76 ms | 0.95 | faster | 0.57 | faster |
| EAX seal, 64 B | ProtonMail/go-crypto | 966.0 ns | 2.15 us | 0.45 | faster | 0.29 | faster |
| EAX open, 64 B | ProtonMail/go-crypto | 908.4 ns | 2.04 us | 0.45 | faster | 0.29 | faster |
| EAX seal, 1350 B | ProtonMail/go-crypto | 9.84 us | 11.58 us | 0.85 | faster | 0.52 | faster |
| EAX open, 1350 B | ProtonMail/go-crypto | 9.02 us | 11.81 us | 0.76 | faster | 0.58 | faster |
| EAX seal, 8 KiB | ProtonMail/go-crypto | 51.77 us | 61.50 us | 0.84 | tie | 0.69 | faster |
| EAX open, 8 KiB | ProtonMail/go-crypto | 52.65 us | 59.88 us | 0.88 | faster | 0.71 | faster |
| EAX seal, 1 MiB | ProtonMail/go-crypto | 6.62 ms | 7.69 ms | 0.86 | faster | 0.73 | faster |
| EAX open, 1 MiB | ProtonMail/go-crypto | 6.60 ms | 8.15 ms | 0.81 | faster | 0.64 | faster |
| Camellia ctr-128, 8 KiB | aead/camellia | 38.12 us | 55.19 us | 0.69 | faster | 0.71 | faster |
| Camellia ctr-128, 8 KiB | dgryski/go-camellia | 38.12 us | 66.83 us | 0.57 | faster | 0.59 | faster |
| Camellia newkey-128 | aead/camellia | 325.7 ns | 106.0 ns | 3.07 | slower | 2.88 | slower |
| Camellia newkey-128 | dgryski/go-camellia | 325.7 ns | 160.2 ns | 2.03 | slower | 2.48 | slower |
| Camellia ctr-256, 8 KiB | aead/camellia | 46.62 us | 71.71 us | 0.65 | faster | 0.69 | faster |
| Camellia ctr-256, 8 KiB | dgryski/go-camellia | 46.62 us | 94.69 us | 0.49 | faster | 0.56 | faster |
| Camellia newkey-256 | aead/camellia | 383.7 ns | 178.5 ns | 2.15 | slower | 2.22 | slower |
| Camellia newkey-256 | dgryski/go-camellia | 383.7 ns | 128.2 ns | 2.99 | slower | 2.67 | slower |

### Curves

| Operation | Compared with | Ours | Theirs | Ratio | Result | Ratio, default build | Result, default build |
|---|---|---:|---:|---:|---|---:|---|
| Ed448 newkey | cloudflare/circl | 64.40 us | 92.75 us | 0.69 | faster | 0.99 | tie |
| Ed448 sign, 64 B | cloudflare/circl | 73.06 us | 97.69 us | 0.75 | faster | 0.99 | tie |
| Ed448 verify, 64 B | cloudflare/circl | 201.10 us | 216.22 us | 0.93 | tie | 1.26 | slower |
| Ed448 sign, 64 KiB | cloudflare/circl | 329.25 us | 344.86 us | 0.95 | tie | 0.89 | faster |
| Ed448 verify, 64 KiB | cloudflare/circl | 322.82 us | 346.94 us | 0.93 | faster | 1.07 | slower |
| X448 newkey | cloudflare/circl | 63.15 us | 112.55 us | 0.56 | faster | 0.88 | faster |
| X448 ecdh | cloudflare/circl | 164.77 us | 193.00 us | 0.85 | unclear | 1.42 | slower |

### Password hashing

| Operation | Compared with | Ours | Theirs | Ratio | Result | Ratio, default build | Result, default build |
|---|---|---:|---:|---:|---|---:|---|
| Argon2 id t3-64MiB p4 | golang.org/x/crypto | 63.83 ms | 64.87 ms | 0.98 | tie | 1.31 | slower |
| Argon2 id t1-2GiB p4 | golang.org/x/crypto | 1.58 s | 1.53 s | 1.04 | unclear | 1.17 | slower |
| Argon2 id t2-19MiB p1 | golang.org/x/crypto | 28.82 ms | 30.07 ms | 0.96 | tie | 1.51 | slower |
| Scrypt N32768 r8 p1 | golang.org/x/crypto | 81.65 ms | 79.00 ms | 1.03 | tie | 1.01 | tie |
| Scrypt N131072 r8 p1 | golang.org/x/crypto | 407.69 ms | 398.44 ms | 1.02 | tie | 1.07 | tie |
