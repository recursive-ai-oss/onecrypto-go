# Test data

- `rfc9579-*.p12`: the examples of RFC 9579 appendix A (password `1234`), from https://www.rfc-editor.org/rfc/rfc9579.txt (SHA-256 `27bf666d6f33d3a0d7540454142dcef69ae935fc4b782ba8fb4a258a3214f872`); A.4 to A.6 are invalid. IETF Trust Legal Provisions.
- `openssl-*.p12` were written by the OpenSSL 3.5.9 `pkcs12 -export` command from a key made for these tests (password `secret`, empty, or `pässwörd €`), and `leaf.der` is its certificate.

- `openssl-legacy.p12` was written the same way by OpenSSL 3.5.5 with `-legacy` (RC2-40, triple DES and a SHA-1 MAC, password `secret`).

| File | SHA-256 |
|---|---|
| `leaf.der` | `f69a163818fabfe278f9e8664f6a71ffadb91ec765dfb879db642fb9d9a713db` |
| `openssl-default.p12` | `78632414e9a6cc4afa46347c443f56a099eac178e073be0e20e74abfe7e2defc` |
| `openssl-empty.p12` | `1e75dd3c0297d375354f38fd94eac1762194ecfd3a402b2d68217339cd8a0b7b` |
| `openssl-pbmac1.p12` | `9145b63ef1034b40f1a116d38ce3e8fd0a5fc649de60939eceace8869ac3005d` |
| `openssl-unicode.p12` | `d2cf266c776dd9f3f2225d52940c9585d3a775167c5ad9b4a88ee3c042de277c` |
| `rfc9579-a1.p12` | `a5aa952ca788f945834c9edb40f0b94b2d845b86d0c80856adc9578d05e9de43` |
| `rfc9579-a2.p12` | `da385cc443abb3bb1872fda6c02a74c1f619c2e6f6abb9dce7793d56388e61d0` |
| `rfc9579-a3.p12` | `c3e2845fcb7f78ea188286448669875474009dd29d299ab234bf6f14f1065a53` |
| `rfc9579-a4.p12` | `cc6c9709db9a96e5e04dfd740d5a739decb4a9b6605694cda1c4958179d58b0f` |
| `rfc9579-a5.p12` | `b03af0abd2075652ed4f17fb014a1b2f7d4f61f3071931dba45e43b13c9a7ffd` |
| `rfc9579-a6.p12` | `d2925861db528cbb14d99d8b0073b203ae1577912430058516b70033c0edc9d0` |
| `openssl-legacy.p12` | `3b244e438f74cf4557b7b427725a2eaa0b1e06875f79abaed7a9612b45ab785d` |
