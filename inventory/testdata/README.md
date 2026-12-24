# Test data

Private keys protected with the password `secret`, made for these tests with each tool's default cost.

- `openssl-pbkdf2.pem`: `openssl genpkey -algorithm ed25519 -aes256` (OpenSSL 3.6.2).
- `openssl-scrypt.pem`: `openssl pkcs8 -topk8 -scrypt` (OpenSSL 3.6.2).
- `openssl.p12`: `openssl pkcs12 -export` of an Ed25519 key and a self-signed certificate (OpenSSL 3.6.2).
- `sshkeygen-pkcs8.pem`: `ssh-keygen -t ecdsa -m PKCS8` (OpenSSH 10.2p1).

| File | SHA-256 |
|---|---|
| `openssl-pbkdf2.pem` | `dfc176059a5d6e4dfee0c6d0872a7c506fbe467d2679d51ba5bb02485b2a801a` |
| `openssl-scrypt.pem` | `d247649b05dfff0d4654f9b60b8cfdf9053a291946244b1af678eebcb4af5b91` |
| `openssl.p12` | `eaf2af76161a4de532f73c91dc42206f1328f47342a66a607bd541a170f4f44a` |
| `sshkeygen-pkcs8.pem` | `2bc5a9dba3dedf5f81c0a6f93fdc3084582e82d292433c31f48099e800aab23b` |
