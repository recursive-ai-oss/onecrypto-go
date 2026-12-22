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
