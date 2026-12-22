# Test data

Made with the OpenSSL 3.5.9 command line tool (`req`, `ca`, `ocsp`) with throwaway
P-256 keys. The CA "Test CA" issued the certificate "leaf" and revoked it for key
compromise; `crl.der` lists it, `ocsp-req.der` asks about it (signed by the leaf key)
and `ocsp-resp.der` answers, signed by the CA. No private key is kept.

    a7a9f136c19ebe25777ed51c9a30badf1370ef43d556a81a3ff4990ddc90a519  ca.der
    620f07d45ac6b56265be6e1a09ceebf7257e124a8bfe61591bbcaf70166967fa  crl.der
    4040e006c8b3ced69929a0b95983daa80b62c90137b7db64cec151ce46bd53dd  leaf.der
    9b19b2a1b39396e2d266a478cb4f1b1770c1f5687fa142c4732515890d030426  ocsp-req.der
    24bbb9dc1d80c674ccdbfabaf74d4b24d24a1d538ce0879d10f295bde687f653  ocsp-resp.der

`rfc9881-ml-dsa-44.der` is the self-signed ML-DSA-44 example certificate of RFC 9881
(IETF Trust, Revised BSD terms for code components).

    9762ddd44288af89bde9213f63212e273815ebbe37f2ce918c496365b1382165  rfc9881-ml-dsa-44.der

## Post-quantum

| File | Source | SHA-256 |
|---|---|---|
| `mldsa.cert.der` | ML-DSA-44 certificate: RFC 9881 appendix C, https://www.rfc-editor.org/rfc/rfc9881.txt, sha256 20ae3b519bc69e32989fa6e625ab8746453eddf457e20ddbfd79d841a44237a2 (IETF Trust Legal Provisions) | `9762ddd44288af89bde9213f63212e273815ebbe37f2ce918c496365b1382165` |
| `mlkem.cert.der` | ML-KEM-512 certificate: RFC 9935 appendix C, https://www.rfc-editor.org/rfc/rfc9935.txt, sha256 9a369bca93a613d0b89b8f4ed119ba9ded91c00acd97ae5b9a2f9b3f02e49b4f (IETF Trust Legal Provisions) | `877316cb8b7e5c389e99b1094de4f60e3bbfda12d2e4acb8c014d84cfc009e6f` |
| `mlkem-issuer.cert.der` | its issuer, the ML-DSA-44 certificate: RFC 9881 appendix C, https://www.rfc-editor.org/rfc/rfc9881.txt, sha256 20ae3b519bc69e32989fa6e625ab8746453eddf457e20ddbfd79d841a44237a2 (IETF Trust Legal Provisions) | `9762ddd44288af89bde9213f63212e273815ebbe37f2ce918c496365b1382165` |
| `slhdsa.cert.der` | SLH-DSA-SHA2-128s certificate: RFC 9909 appendix C, https://www.rfc-editor.org/rfc/rfc9909.txt, sha256 2c77519a6eeff691a2931a86643b0c9346ce7018303316d864cad1e585a5a50b (IETF Trust Legal Provisions) | `a193f351fb6adda8d2d273fdeac4d01ad17a4774d59de9e1afadcca0544900b0` |
| `hss.cert.der` | hss certificate: RFC 9802 appendices A to C, https://www.rfc-editor.org/rfc/rfc9802.txt, sha256 6c38403a3c6c14149a9f44c979320d7d26451e13148c5d760e604d002ba23d2a (IETF Trust Legal Provisions) | `265ebe1fd5c4900c644abd99555333b5b92f0dbd7236b7f4687b39025fa58817` |
| `xmss.cert.der` | xmss certificate: RFC 9802 appendices A to C, https://www.rfc-editor.org/rfc/rfc9802.txt, sha256 6c38403a3c6c14149a9f44c979320d7d26451e13148c5d760e604d002ba23d2a (IETF Trust Legal Provisions) | `98f49b91079abb718ae290452724bcad98a0fffcda6dc7ee5ae7aee92bc43b73` |
| `xmssmt.cert.der` | xmssmt certificate: RFC 9802 appendices A to C, https://www.rfc-editor.org/rfc/rfc9802.txt, sha256 6c38403a3c6c14149a9f44c979320d7d26451e13148c5d760e604d002ba23d2a (IETF Trust Legal Provisions) | `bb33d12b2dcaed95d518c6af9031bf95f5db7f36d6e254fdc374de88e7ae4184` |
| `composite.json` | private keys and certificates of the test vectors of draft-ietf-lamps-pq-composite-sigs-19 and -kem-24, see composite/testdata (same sources and licence) | `4db388c220841325f5caf6878bb2a8bda01cfac584b436f227262796e34a180b` |

`sha1-root.pem`: a self-signed certificate signed with SHA-1, made with `openssl req -x509 -sha1 -newkey rsa:2048` (OpenSSL 3.6.2). The key was discarded.
