# Test data

- `rfc8410-*.pem`: the examples of RFC 8410 section 10, from https://www.rfc-editor.org/rfc/rfc8410.txt (SHA-256 `90a0ff0b3dd661d3e26e1873f40f2ca8b41709a7bbd755a1ed3599c4746313d2`). IETF Trust Legal Provisions.
- The other files are keys made for these tests with the OpenSSL 3.5.9 command: `genpkey` and `pkcs8 -topk8 -nocrypt`, `pkey -pubout`, `pkcs8 -topk8` (PBKDF2, scrypt and PBE-SHA1-3DES, password `secret`), `pkey -traditional` and `ec`. They protect nothing.

| File | SHA-256 |
|---|---|
| `bp256.key.der` | `026a5f39ea243a9f299a376cf7050f19a03fe53b37625fe09046d3cec3b6bc81` |
| `bp256.pub.der` | `ba08791bb743e5d982031ae314edcd019d93e78b89f805cbc040ee9e29c8589c` |
| `ed25519.key.der` | `5cc46d7a36a5c1f0237d8acfa54930d56c921b8e2bfa6b0386a35c57249274f6` |
| `ed25519.pub.der` | `f62a7002f6b17d80dc33c06075ee6c57b5fb9da9e4f2172b52bfc860a8383fb4` |
| `ed448.key.der` | `9d560981731fecc436f4590092769a5f5480f35873c24b6988119c53191f6f69` |
| `ed448.pub.der` | `f1f8b0cd58fb47580c1ec0223b39e9da43773ed12232d97216c74c802bc630d6` |
| `p256.3des.der` | `df0d48550754404a5bcd12486adf7ea0f13f48451f0e0a0a347d08174e2342ab` |
| `p256.dek.pem` | `83c1047074583ba348ba5193198876d041104b2c95b02f9bcddfc0c1f8dcae5e` |
| `p256.key.der` | `4d93bab984931437dec61808b58dedd1b25f1e68d071fbd9d350255d6316a839` |
| `p256.pbkdf2.der` | `1fb907fc8749bc5da6a3478792bca0ef0406f43a463debcb1b410e78d9436d54` |
| `p256.pub.der` | `caf5d8f633d7bd3bd58b777ae6e252f673797c548254d911e505101e13679709` |
| `p256.scrypt.der` | `eba244b4cf8d008b556f7126e84ac126e489b5be86468fdcd8ea8964c5c90112` |
| `p256.sec1.der` | `8add625475c526ab697b83b58f8e0099e624d3788ad94432941b148f31525052` |
| `p384.key.der` | `2916f76d6d8aca8afd2da65e5c9c769e8834c05c3f1cb6c11d744520fcac4067` |
| `p384.pub.der` | `f7a45b58dc9851f81ca1689b1c05c4eadae3b7f9ecdb2bd1bd4b1a7e8b09991e` |
| `rfc8410-private-v2.pem` | `a7cc1efd420b972a1b0776cc8b703624c62617eb2be3705876cc145227bd8427` |
| `rfc8410-private.pem` | `4b4fc44435f8d20dd4e915752db1019d3936877152b95d5f39414f422b1110cd` |
| `rfc8410-public.pem` | `f7a7c27ec5c95e97c8f2c4bc8483dad6b086101d7ce86272e09521ca25b32ead` |
| `rsa.key.der` | `0caa4179e84f2d62b4a5ee731aafcb0bf1f50457fc67856db4c5c80479e5dc80` |
| `rsa.pkcs1.der` | `968a5aba677d34609a7ea0a67833ee11c52e3d1f51e5fd6ee6f6846972784d0c` |
| `rsa.pub.der` | `50c99874de870cf3278fffcb1ba8324cdb008985c9c5cd04c1e69b1c08cd940a` |
| `x25519.key.der` | `0f290eb48786257944a6136339c03d8cbc47364ed33f82a1a1b42bd7461dcd14` |
| `x25519.pub.der` | `420a7806332cd3fec840780e82ee8f4d4712e548fbced7834da70691a19d4acc` |
| `x448.key.der` | `15ba0bea6f078599f1e3fe61806b95699c4d7602748735c5b8c95834beb0861d` |
| `x448.pub.der` | `a25e00f5accf2f72d19438fe257219333b3d0334176e0d972bf6ee19c45bc99b` |

## Post-quantum

| File | Source | SHA-256 |
|---|---|---|
| `mldsa-seed.der` | ML-DSA-44 private key, seed form: RFC 9881 appendix C, https://www.rfc-editor.org/rfc/rfc9881.txt, sha256 20ae3b519bc69e32989fa6e625ab8746453eddf457e20ddbfd79d841a44237a2 (IETF Trust Legal Provisions) | `c823cb6a31172daa8af670a22c0f049af972bf1cb39a4a95971aa8c0c659dff4` |
| `mldsa-expanded.der` | ML-DSA-44 private key, expanded form: RFC 9881 appendix C, https://www.rfc-editor.org/rfc/rfc9881.txt, sha256 20ae3b519bc69e32989fa6e625ab8746453eddf457e20ddbfd79d841a44237a2 (IETF Trust Legal Provisions) | `35cb529103b3a9ed502fecb438a671ff11bb05fb4afa99301d06240883a74106` |
| `mldsa-both.der` | ML-DSA-44 private key, both form: RFC 9881 appendix C, https://www.rfc-editor.org/rfc/rfc9881.txt, sha256 20ae3b519bc69e32989fa6e625ab8746453eddf457e20ddbfd79d841a44237a2 (IETF Trust Legal Provisions) | `e355e29f28e537fcf3aff28354016415146d7f801a57136c241bb6e9addfaa30` |
| `mldsa-inconsistent-1.der` | inconsistent key, example 1: RFC 9881 appendix C, https://www.rfc-editor.org/rfc/rfc9881.txt, sha256 20ae3b519bc69e32989fa6e625ab8746453eddf457e20ddbfd79d841a44237a2 (IETF Trust Legal Provisions) | `a2cf7a6f0389b4d1be8c1bd5e46da0eb5cc2bc787c3f9b2ec050f19ee0d42c01` |
| `mldsa-inconsistent-2.der` | inconsistent key, example 2: RFC 9881 appendix C, https://www.rfc-editor.org/rfc/rfc9881.txt, sha256 20ae3b519bc69e32989fa6e625ab8746453eddf457e20ddbfd79d841a44237a2 (IETF Trust Legal Provisions) | `9f258d3fed62e43a772ae43e40b76019e73b4032ea08c548410b64d2c68f4278` |
| `mldsa-inconsistent-3.der` | inconsistent key, example 3: RFC 9881 appendix C, https://www.rfc-editor.org/rfc/rfc9881.txt, sha256 20ae3b519bc69e32989fa6e625ab8746453eddf457e20ddbfd79d841a44237a2 (IETF Trust Legal Provisions) | `3d6f7b341a6833bce053c0e17a4c8c787cc12e0f4964a87370b26ee8e58dc6d5` |
| `mlkem-seed.der` | ML-KEM-512 private key, seed form: RFC 9935 appendix C, https://www.rfc-editor.org/rfc/rfc9935.txt, sha256 9a369bca93a613d0b89b8f4ed119ba9ded91c00acd97ae5b9a2f9b3f02e49b4f (IETF Trust Legal Provisions) | `0fc934e3fb800359c219f4ede9fe4a1ae14018a20db779dcbaf2c8aba4fd6156` |
| `mlkem-expanded.der` | ML-KEM-512 private key, expanded form: RFC 9935 appendix C, https://www.rfc-editor.org/rfc/rfc9935.txt, sha256 9a369bca93a613d0b89b8f4ed119ba9ded91c00acd97ae5b9a2f9b3f02e49b4f (IETF Trust Legal Provisions) | `38be7feecbbe6e6e466a0d7b5bb53e09040c3678e22fb2c0772c701c2372c858` |
| `mlkem-both.der` | ML-KEM-512 private key, both form: RFC 9935 appendix C, https://www.rfc-editor.org/rfc/rfc9935.txt, sha256 9a369bca93a613d0b89b8f4ed119ba9ded91c00acd97ae5b9a2f9b3f02e49b4f (IETF Trust Legal Provisions) | `8426d7497a2ff1a4854b7d1ece4e8f976c721f314c3f653189f8e4b2a2bc5b0d` |
| `mlkem-inconsistent-1.der` | inconsistent key, example 1: RFC 9935 appendix C, https://www.rfc-editor.org/rfc/rfc9935.txt, sha256 9a369bca93a613d0b89b8f4ed119ba9ded91c00acd97ae5b9a2f9b3f02e49b4f (IETF Trust Legal Provisions) | `f73ef6705d273582c71e086f8c5124a54709f7cb38c3df6893635888e06986b7` |
| `mlkem-inconsistent-3.der` | inconsistent key, example 3: RFC 9935 appendix C, https://www.rfc-editor.org/rfc/rfc9935.txt, sha256 9a369bca93a613d0b89b8f4ed119ba9ded91c00acd97ae5b9a2f9b3f02e49b4f (IETF Trust Legal Provisions) | `d46441fb4354c3e4851bb30968ffe1af12497c683978e3fcebc197106e2f44a2` |
