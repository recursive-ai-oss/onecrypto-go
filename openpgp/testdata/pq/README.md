# Post-quantum test data

- `a1`-`a7` keys, `aN3`/`a24` messages, `aN4.sig` signatures and `content`: the
  samples of RFC 9980, appendix A (IETF Trust, Revised BSD).
- `ky*`: keys and messages made with GnuPG 2.5.25 from throwaway keys
  (same licence as the module). GnuPG decrypts them.
- `binding-sha1.pgp`, `binding-sha256.pgp`: the A.1 certificate with its subkey
  bound again over those digests, built for these tests.

Hashes are in `SHA256SUMS`.
