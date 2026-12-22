# Test vectors

`w3c-c14n10.json` holds the examples of section 3 of Canonical XML 1.0,
https://www.w3.org/TR/2001/REC-xml-c14n-20010315 (SHA-256 of the page
09c02ef3bc0f8364b00b16fb06092637c08e8f38cf223d47a5862eacc2956bc05), under the
W3C Document License. Copyright © World Wide Web Consortium.

Changes: the document type declarations are removed, as they are not accepted
here, with the attribute default of 3.3 written into the input and the two
lines of 3.4 that depend on declared attribute types dropped. Example 3.5 needs
entities and is left out. Example 3.7, the examples of Canonical XML 1.1 and
those of Exclusive Canonicalization are written out in `c14n_test.go`.

SHA-256 of the file: f7eda0b826a2522e3705be0e6ccb162948cddc86119f790fa3d6bb3d49685d1e
