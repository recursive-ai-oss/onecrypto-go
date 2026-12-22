# Test data

NIST ACVP-Server (https://github.com/usnistgov/ACVP-Server), `gen-val/json-files/`,
commit c719d09ba78c58c8a2083f0967c23fafb2e088bc. US government work, NIST notice.
Each file is a selection of cases from the published set, gzip-compressed JSON;
the signature of a generation case is kept as its SHA-256.

| File | Source | SHA-256 |
|---|---|---|
| `acvp-keygen.json.gz` | SLH-DSA-keyGen-FIPS205, one case per parameter set | `7881359cf3d859b8f4acbd10a6b50f777d436f186281117f0bac5e60c2afe9ca` |
| `acvp-siggen.json.gz` | SLH-DSA-sigGen-FIPS205, external interface | `3a658ca9c7950fc317f8447bdb60810c3468b276e61cc379db494d31264cec06` |
| `acvp-sigver.json.gz` | SLH-DSA-sigVer-FIPS205, external interface | `78d86c5e1f73969544999c2ea962435b0593830a491175c2294d5b704ed452fa` |
