# Test data

| File | Source | SHA-256 |
|---|---|---|
| `openssl-blowfish.txt` | Single blocks (8-byte keys and key lengths 1 to 24), CBC and CFB64, computed by the legacy provider of OpenSSL 3.6.2 on inputs derived with SHA-256. Made with `python3 blowfish-openssl.py > openssl-blowfish.txt`. Generated data, no licence restriction. | `7474d1090ce8325a10a804357f363a2d827382bc1669203f652f080310af4001` |
| `blowfish-cfb.txt` | Computed by running PyCryptodome 4.8.0 and OpenSSL 3.6.2 on random inputs. Generated data, no licence restriction. | `0edb5c868200b03e085b87680facb500430f883cc10293db1fa93204d87fd410` |
| `libreoffice-blowfish.txt` | A document of our own, encrypted by LibreOffice 26.2.6.3. MIT OR Apache-2.0. | `3b268ee0fe705f06f89b45cde425ce029534378be78cd96d46dab83546d1c230` |
| `gnupg-sed.txt` | Messages written by gpg (GnuPG) 2.4.8 with `--rfc2440 --symmetric`, and the session keys it reports. Our own data. MIT OR Apache-2.0. | `61cc80a4f2f0f3cfde4e7128eea5edae1527e6c12eaa1477b0fedeebc16ba9bf` |
| `twofish-ecb_ival.txt` | The intermediate value and table tests of the Twofish submission (`ecb_ival.txt`), unchanged, from https://www.schneier.com/academic/twofish/ . Published test vectors; no licence is stated. | `3f39fb2b1c2daa2728dfe888bd2f9ff94675eafcc9f4222f2623fb397ccffd1f` |
| `cast5-rfc2144.txt` | The single plaintext-key-ciphertext sets of RFC 2144 appendix B.1, from https://www.rfc-editor.org/rfc/rfc2144.txt (SHA-256 `05f382eb588517d8c34624d4425838805d420abe94ab41b9fb9cb520eb6f51c7`). IETF Trust Legal Provisions. | `c3c9e50411b387713fc2d6f47ba3440cea1989fa39e8790e2244f6b326547a9b` |
| `dsa_2048_256_sha256_test.json` | Wycheproof `testvectors_v1/dsa_2048_256_sha256_test.json` at commit d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9, unchanged, from https://github.com/C2SP/wycheproof . Apache-2.0. | `08a050e4e000bf56bc7ef2399c9c3155ac24fb22be9a0a78eaf391018456d94c` |
| (in `ripemd160_test.go`) | The test values published by the designers at https://homes.esat.kuleuven.be/~bosselae/ripemd160.html (SHA-256 of the page `2c93056656682146eedb9cc4848f22b100f5b078226c990c02081db9b972f2d7`). Published test values; no licence is stated. | |
