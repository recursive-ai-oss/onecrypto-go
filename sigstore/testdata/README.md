# Sigstore fixtures

Test vectors, unmodified.

- `a.txt` and the directories: `test/assets/bundle-verify` of
  [sigstore-conformance](https://github.com/sigstore/sigstore-conformance),
  commit `acb38c9ee4274fa058127e6a5a4cdb9e94e449e1`, Apache-2.0.
- `public-good.json`: `targets/trusted_root.json` of
  [root-signing](https://github.com/sigstore/root-signing), commit
  `6ca0425e639f9ba5a87a1394368f8a9ee5e7ca7c`, Apache-2.0.

SHA-256:

```
a0cfc71271d6e278e57cd332ff957c3f7043fdda354c4cbb190a30d56efa01bf  a.txt
2a554bdc16f2d753c93a984b864de1ee62fa43d4b48a9dd5ad994269ecf87f63  bundle-with-sct-with-extensions/bundle.sigstore.json
036559138f953a8a129ccb1b6614bc56296c5318ea97706d0fb4fdfc8434b812  bundle-with-sct-with-extensions/trusted_root.json
0b205ad5900e2f8009cb97a1e97c38e7759a64e4356ac97797bf3cbf7d7551c7  happy-path-intoto-in-dsse-v3/bundle.sigstore.json
1dfecc13bda3c8049b2ba3936ff519b1c0e983857dd2afd476c85524acb6019f  happy-path-v0.1/bundle.sigstore.json
5d84161191e6d3f4c0b95ff68296461a62fd180ad0b053da6292bf617ed033b3  happy-path-v0.3/bundle.sigstore.json
330a043220fa13e01d68a7db39c89e12b0c4c3b6a0346fe624b0903f1303b5b2  intoto-with-custom-trust-root/artifact
2793c9d4c607bc634f81719caa449b870b9f5634f6225233edd8bb125c0ab8ae  intoto-with-custom-trust-root/bundle.sigstore.json
7d76b75f0a696b5f6cbddb1d16cf80ec66f8fc26cf876cbd6fae87196734e749  intoto-with-custom-trust-root/trusted_root.json
3a7cbc7ce43ebe9af2fc6ad86e6ac28ff3f11e2fa51e971af88efbcc9ea4457d  managed-key-happy-path/bundle.sigstore.json
be23225356911668bb870173733013d2211ec0ed0a3738ee7b74de1e20bcf5d7  managed-key-happy-path/key.pub
6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66  public-good.json
74b81c47e0310ebcb2ae2b0222fdb19d0279d2b0f4ca5b11e561ec9b4116c875  rekor2-checkpoint-two-sigs-from-origin/bundle.sigstore.json
ed6a9cf4e7c2e3297a4b5974fce0d17132f03c63512029d7aa3a402b43acab49  rekor2-checkpoint-two-sigs-from-origin/trusted_root.json
56e79ba9f94a34aba285769574c456601f38beeaa48a3acb67f8d5db706f9420  rekor2-dsse-happy-path/bundle.sigstore.json
1339f5912dbc7177439f0e4197ba0b7c4fbe46c4152f258925ef3de319d5eca3  rekor2-dsse-happy-path/trusted_root.json
3a5ce62cee2653969be846a41e8332eae82c633cdfafe6db48b10e60939518dd  rekor2-happy-path/bundle.sigstore.json
ed6a9cf4e7c2e3297a4b5974fce0d17132f03c63512029d7aa3a402b43acab49  rekor2-happy-path/trusted_root.json
1dfecc13bda3c8049b2ba3936ff519b1c0e983857dd2afd476c85524acb6019f  trust-root-tlog-validity-end-inclusive/bundle.sigstore.json
52b2af38cbe5b23debd2faa6cba63c11d69013c0854b71ebcacb3ded584834ff  trust-root-tlog-validity-end-inclusive/trusted_root.json
```
