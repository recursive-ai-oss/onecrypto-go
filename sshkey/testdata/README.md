# Test data

Keys and certificates made for these tests with OpenSSH `ssh-keygen` (passphrase `secret` for `enc-*`): `-t`, `-p -Z`, `-s` and `-e -m RFC4716`. They protect nothing.

| File | SHA-256 |
|---|---|
| `ecdsa` | `053eb3c75d357581a4162a2d34b0de2943937e229967e7e6956e8a25827a9514` |
| `ecdsa-cert.pub` | `83666a7d033cfb714b6a705845a1937b9a0bb79ae877c99158324a61a71aea58` |
| `ecdsa.pub` | `e979d7479fcd51ecc026f0adf055ec22f4d0e3a516b095469d00b58146868cab` |
| `ed25519` | `7f174b6b1f815fd3322c9c4ccd11ccc7014e775b8408017200c4f7790de73ef8` |
| `ed25519-cert.pub` | `31a611c71c9c3db93b2816b2c39f2293972a7a45d82d13f9ae407663feecf4c8` |
| `ed25519.pub` | `f5e9524a28a0bca2884f263d43140d981bec6314c60dce26c1ecc699920de018` |
| `enc-aes128-cbc` | `01c0b9cd6ff02fad693814362181a1d883fefd1e909a2a46a33c571fa49ead55` |
| `enc-aes256-ctr` | `f37d06640b39b50253c4bd799f4bbbdcbc3bd071b08627737b36d50a656da02c` |
| `enc-aes256-gcm` | `9adf93d6a34a316011e45ab82b62d93c31c81f20492ea48eea3ef1935bd92e21` |
| `rsa` | `d6bc3305f509e8ffd2f76efedfc2a62ebed131e6866f645c6dbc8d04faba10c2` |
| `rsa.pub` | `019cec11f8e0c442196372df45a09d24d723d2b98ca30d82881dcbe7b0bfdcc2` |
| `rsa.rfc4716` | `3010f8b7c3f3ce1c05a1fe890373a7d8eb26589d65e04c3a82465f129f03f2ff` |

`dsa`, `dsa-enc` (passphrase `test passphrase`) and `dsa.pub` were made with PuTTY's `puttygen`, as current OpenSSH has no DSA. `openssh.krl` was made with `ssh-keygen -k` (OpenSSH 10.2) from the authority `krl-ca.pub`; it revokes `krl-revoked.pub`, serial numbers 5, 100-200, 1000, 1002, 1004, 1006, 1008, 1009 and 1013 and the key id `mallory`. `krl-cert7.pub` is a certificate of that authority with serial 7.

`webauthn.json` holds assertions from section 16 of W3C Web Authentication Level 3 (<https://www.w3.org/TR/webauthn-3/>, W3C Software and Document License), with the public key taken from the registration of each.

| File | SHA-256 |
|---|---|
| `dsa` | `138aa36d02540285724e9797d3506c602f538e0c4177e448d16cce5b9d708e4f` |
| `dsa-enc` | `ccf5288ff8d55b416383b40a027aa40912a45fcef12450beac61f4ff3b9a8730` |
| `dsa.pub` | `5d8a22f4a6a4dad08a8885547a1c44a4805ca2a244ac5ca7a1d974e3128a4e53` |
| `openssh.krl` | `32bdbe5f1eb06bbe3ff6df16c1ee3c97818754b435c0d955f6f97095de2155bc` |
| `krl-ca.pub` | `6b55bf13fc5e1d2406da5868c690d49390613bae70382f026c584ee35a3f9b4c` |
| `krl-revoked.pub` | `b152944db6e5a4480856bd233b94f7f5c2d82339f0b268405a86664fb15105f1` |
| `krl-cert7.pub` | `84ee762da64f8102f897ea284fc7c176c5e2b4efd108ad703eb98d7802419e7b` |
| `webauthn.json` | `f5ece20c9c25656dcd3fd462534299a615d42af752e4a31af891db51194272ea` |

`openssh-check.json` holds certificates and revocation lists made with `ssh-keygen` and whether OpenSSH 10.6p2 let them through, run on loopback: `sshd` for user certificates (with `TrustedUserCAKeys`, and with a `cert-authority` line) and `ssh` with `@cert-authority` for host certificates. `enforced` lists the critical options the caller of `Check` declares. SHA-256 `2f7e9f22a5d8a91c1d3ecc50b118ea943d1b8d87e28c56a3f0eabd44240fda02`.
