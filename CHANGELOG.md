# Changelog

## Unreleased

- CMS and S/MIME, and OpenPGP (RFC 9580 and RFC 9980), with GnuPG's files and trust.
- X.509 certificates, requests, CRLs and OCSP, issuance and RFC 5280 path validation; time-stamps.
- XML signatures and AdES (CAdES, XAdES, ASiC, trusted lists); PAdES signatures in `ades`, PDF files through the separate `pdf` module.
- PKCS #8, PKCS #12 and OpenSSH keys and certificates; age, minisign, signify, SSHSIG and Sigstore.
- Primitives the standard library lacks, post-quantum ones included, and read-only legacy algorithms.
- Enrollment and fetching clients, keys held in agents, an inventory scanner and the `onecrypto` command.
- Keys in PKCS #11 tokens and the Windows and macOS key stores, in the separate `hwkeys` module.
