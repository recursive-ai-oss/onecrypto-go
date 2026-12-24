# onecrypto guide

The common jobs, one section each. The code is from [guide_test.go](guide_test.go), which is built and run with the module's tests. Every package's reference documentation says more, and has further examples.

onecrypto has not been independently audited. Read [Safety](#safety) before relying on it.

- [Which package](#which-package)
- [Loading keys and certificates](#loading-keys-and-certificates)
- [S/MIME and CMS](#smime-and-cms)
- [OpenPGP](#openpgp)
- [Certificates](#certificates)
- [OCSP and time-stamps](#ocsp-and-time-stamps)
- [XML signatures and AdES](#xml-signatures-and-ades)
- [age, minisign, SSH and Sigstore](#age-minisign-ssh-and-sigstore)
- [Keys held elsewhere](#keys-held-elsewhere)
- [Policy, limits and errors](#policy-limits-and-errors)
- [Safety](#safety)

## Which package

All import paths begin with `recursiveai.org/go/onecrypto`.

| To | Use |
|---|---|
| read any key or certificate file | the root package, `Load` |
| sign, verify, encrypt or decrypt S/MIME and CMS | `cms` |
| work with OpenPGP keys and messages | `openpgp`; `openpgp/gnupg` for GnuPG's files and trust |
| validate certificate chains | `pkix/validate` |
| read, build and issue certificates, CSRs and CRLs | `pkix` |
| write private keys and PKCS #12 files | `pkcs8`, `pkcs12`, `sshkey` |
| issue OpenSSH certificates and decide whether one may be used, keep key revocation lists, check SSH signature blobs | `sshkey` |
| ask or answer OCSP; make or check time-stamps | `ocsp`, `tsp` |
| sign XML; make long-term (AdES) signatures | `xmldsig`; `ades`, `ades/trustlist` |
| use age, minisign, signify, SSH signatures, Sigstore | `age`, `minisign`, `signify`, `sshsig`, `sigstore` |
| use keys that are held elsewhere | `agent`, `online/azurekv`, `online/csc`, the `hwkeys` module |
| fetch revocation data, enroll for certificates | `online` and the packages below it |
| say which algorithms are acceptable | `policy` |

Only `online` (with the packages below it), `agent` and the command line tool open network connections themselves. Elsewhere, what needs fetching is a function or interface you pass in. (`validate.SystemAnchors` asks the operating system, which on Windows and macOS may fetch certificates.)

## Loading keys and certificates

`onecrypto.Load` tells by the content what a file is: DER or PEM certificates, CRLs, requests and keys, PKCS #12, certificate-only CMS messages, and OpenSSH keys and certificates.

```go
func load(data, passphrase []byte) error {
    loaded, err := onecrypto.Load(data, &onecrypto.LoadOptions{Passphrase: passphrase})
    if err != nil {
        return err
    }
    for _, c := range loaded.Certificates {
        fmt.Println("certificate", c.Subject)
    }
    for _, k := range loaded.PrivateKeys {
        if signer, ok := k.Signer(); ok {
            fmt.Printf("signing key %T\n", signer.Public())
        }
    }
    for _, w := range loaded.Warnings {
        fmt.Println("weak protection:", w.Algorithm, w.Reason)
    }
    return nil
}
```

Loading checks no signature and trusts nothing. Weak protection of a file is reported in `Warnings`, not refused. OpenPGP, age, minisign and signify files are read by their own packages; armored OpenPGP data gives `ErrUnsupported`.

To write a private key, use `pkcs8.Encrypt` over `pkcs8.Marshal`, or `pkcs12.Marshal` for a key with its certificates.

## S/MIME and CMS

The packages work on binary CMS. MIME headers, base64 and putting the signed entity into canonical form (CR LF line ends) are your mail library's job.

### Sign

A detached signature is the second part of a `multipart/signed` message, and `micalg` is its parameter. A nil options value writes the content inside the signature instead. `cms.Sign` does the same from an `io.Reader` to an `io.Writer`.

```go
func signMail(entity string, alice *pkix.Identity) (signature []byte, micalg string, err error) {
    signer := cms.Signer{PKIXCertificate: alice.Certificate, Key: alice.PrivateKey}
    micalg, err = cms.MICAlg(signer)
    if err != nil {
        return nil, "", err
    }
    signature, err = cms.SignBytes([]byte(entity), []cms.Signer{signer}, &cms.SignOptions{Detached: true})
    return signature, micalg, err
}
```

### Verify

You say what to trust: `Roots`. Without it verification fails, unless you set `SignatureOnly`, and then success says nothing about who signed. By default the signer's certificate must be usable for e-mail; set `KeyUsages` for anything else.

```go
func verifyMail(signature []byte, entity, from string, roots []*x509.Certificate, crls []*pkix.CRL) (string, error) {
    res, err := cms.VerifyDetached(bytes.NewReader(signature), strings.NewReader(entity),
        &cms.VerifyOptions{Roots: roots, CRLs: crls})
    status := "signed"
    switch {
    case errors.Is(err, validate.ErrRevocationUnknown):
        // Nothing is wrong, but whether the certificate was withdrawn is open.
        // Say so wherever the signature is shown.
        status = "signed (revocation not checked)"
    case err != nil:
        return "", err
    }
    // A trusted signature says who signed, not that they wrote this mail:
    // compare the certificate with the sender yourself.
    for _, s := range res.Signers {
        for _, address := range s.EmailAddresses() {
            if strings.EqualFold(address, from) {
                return status + " by the sender", nil
            }
        }
    }
    return status + " by someone else", nil
}
```

A nil error means at least one signer, every signature sound and every signer trusted, with a known revocation status. Lists and responses come from `CRLs`, `OCSP` and the message itself; nothing is fetched. See [Revocation](#revocation). Countersignatures don't affect the error.

For a signature that carries its content, use `cms.Verify` or `cms.VerifyBytes`. `Verify` writes the content before it has checked the signature: throw it away on any error.

### Encrypt and decrypt

`IssueEncryption` in `pkix` makes a certificate and RSA key to try this with. Encryption does **not** validate the recipient's certificate: do that first, see [Certificates](#certificates).

```go
func encryptMail(entity []byte, to *pkix.Certificate) ([]byte, error) {
    // AES-256-GCM unless told otherwise. For a reader that knows only CBC,
    // set Cipher: policy.AES256CBC.
    return cms.EncryptBytes(entity, []cms.Recipient{{PKIXCertificate: to}}, nil)
}
```

```go
func decryptMail(message []byte, bob *pkix.Identity) ([]byte, error) {
    keys := []cms.RecipientKey{{PKIXCertificate: bob.Certificate, Key: bob.PrivateKey}}
    content, res, err := cms.DecryptBytes(message, keys, nil)
    if err != nil {
        return nil, err
    }
    fmt.Println(res.Cipher, res.Authenticated)
    return content, nil
}
```

A nil error from `decryptMail` does not say who sent the message. Sign and encrypt for that.

Much S/MIME mail uses AES-CBC, which can't show that it was altered. It is refused (`ErrPolicy`) unless you set `DecryptOptions.AllowUnauthenticated`; read [CBC and padding oracles](#cbc-and-padding-oracles) first. Triple DES and RC2 also need `AllowLegacyCiphers`.

## OpenPGP

### Make a key, store it, share it

`Armored` and `WriteTo` write what you may give to others, never the secret key. `ArmoredSecret` and `WriteSecretTo` write the secret key. Two other calls carry it, for their own purposes: `Certificate.NewSetupMessage` (to move a key to another mail client, encrypted under a setup code) and `gnupg.CertDir.InsertTrustRoot` (a certificate directory's trust root). Without a passphrase, the secret key is written unprotected.

```go
func makeKey(dir string, passphrase []byte) (public []byte, err error) {
    alice, err := openpgp.Generate(&openpgp.GenerateOptions{
        UserIDs:    []string{"Alice <alice@example.com>"},
        Passphrase: passphrase,
        Lifetime:   2 * 365 * 24 * time.Hour,
    })
    if err != nil {
        return nil, err
    }
    // The secret key: your own storage only.
    secret, err := alice.ArmoredSecret()
    if err != nil {
        return nil, err
    }
    if err := os.WriteFile(filepath.Join(dir, "alice.key"), secret, 0o600); err != nil {
        return nil, err
    }
    // The public key, to hand out. It never holds secret key data.
    return alice.Armored()
}
```

There is no web of trust in these calls: a signature is accepted when a certificate **you** passed made it. Before you pass one, establish whose it is, for example by comparing its fingerprint (`cert.Fingerprint()`) over another channel. A certificate found in a directory is only what the directory chose to give.

### Encrypt

This signs as well, inside the encryption.

```go
func encryptPGP(data, bobPublic []byte, secretFile string, passphrase []byte) ([]byte, error) {
    bob, err := openpgp.ParseCertificates(bobPublic, policy.Limits{})
    if err != nil {
        return nil, err
    }
    secret, err := os.ReadFile(secretFile)
    if err != nil {
        return nil, err
    }
    alice, err := openpgp.ParseCertificates(secret, policy.Limits{})
    if err != nil {
        return nil, err
    }
    unlock := func(*openpgp.Key) ([]byte, error) { return passphrase, nil }
    return openpgp.EncryptBytes(data, bob, &openpgp.EncryptOptions{
        Signers: []openpgp.Signer{{Certificate: alice[0]}},
        Sign:    openpgp.SignOptions{Passphrase: unlock},
        Armor:   true,
    })
}
```

### Decrypt

`mine` are your secret certificates, `senders` those you accept signatures from. Without `DecryptOptions.Verify` no signature is checked, and anyone can have written the message.

```go
func decryptPGP(message []byte, mine, senders openpgp.Keyring, passphrase []byte) ([]byte, error) {
    content, _, err := openpgp.DecryptBytes(message, mine, &openpgp.DecryptOptions{
        Passphrase: func(*openpgp.Key) ([]byte, error) { return passphrase, nil },
        // Demand a good signature from one of senders, inside the encryption.
        Verify: &openpgp.VerifyOptions{Signers: senders},
    })
    return content, err
}
```

`Decrypt` streams from an `io.Reader` to an `io.Writer`; what it has written is worthless if it returns an error.

### Sign and verify

```go
func signPGP(file string, signers []openpgp.Signer, trusted openpgp.Keyring) error {
    f, err := os.Open(file)
    if err != nil {
        return err
    }
    defer f.Close()
    var signature bytes.Buffer
    if err := openpgp.SignDetached(&signature, f, signers, nil); err != nil {
        return err
    }

    if _, err := f.Seek(0, io.SeekStart); err != nil {
        return err
    }
    res, err := openpgp.VerifyDetached(&signature, f, &openpgp.VerifyOptions{Signers: trusted})
    if err != nil {
        return err
    }
    for _, s := range res.Valid() {
        fmt.Printf("good signature by %X\n", s.Signer.Fingerprint())
    }
    return nil
}
```

For a secret key with a passphrase, set `SignOptions.Passphrase`. A nil error from verification means at least one valid signature and no invalid one; signatures by unknown keys don't count either way. Set `AllSignatures` to require every one. A detached signature file may hold several `PGP SIGNATURE` blocks; all their signatures are read and judged together. A public key block after them is ignored, and `Result.IgnoredKeyBlocks` counts it. `openpgp.Sign`, `SignCleartext`, `Verify` and `VerifyCleartext` handle inline and cleartext signed messages.

## Certificates

### Validate a path

Certificates here are `pkix.Certificate`, which also holds keys that `crypto/x509` can't. Convert with `pkix.FromX509` and `Certificate.X509`, or parse with `pkix.ParseCertificate`.

```go
func checkServer(leaf *pkix.Certificate, roots, intermediates []*pkix.Certificate, crls []*pkix.CRL) error {
    report, err := validate.Validate(leaf, &validate.Options{
        Anchors:       validate.Anchors(roots...),
        Intermediates: intermediates,
        CRLs:          crls,
        ServerName:    "www.example.com",
    })
    // The error is nil only when the verdict is Valid. The report says more.
    switch {
    case err == nil && report.Revocation == validate.RevocationGood:
        fmt.Println("valid, not revoked")
    case err == nil:
        // Only when the options allow an unknown status.
        fmt.Println("valid, revocation not checked")
    case errors.Is(err, validate.ErrRevocationUnknown):
        fmt.Println("nothing wrong found, but revocation could not be checked")
    default:
        return err
    }
    return nil
}
```

The error of `Validate` is nil only when the path is accepted, and the report is always there to show why. Without `ServerName` no name is checked.

Only the anchors you give confer trust. For the operating system's roots, call `validate.SystemAnchors(leaf, options)` and add what it returns to `Anchors`; it says what it can't see.

### Revocation

By default every certificate below the anchor needs a known status. Supply `CRLs` and `OCSP`, or let `validate.ValidateContext` ask an `&online.Source{}` to fetch them. A slow server can hold such a call for many minutes, so give the context a deadline.

A status is **good**, **revoked** or **unknown**. Unknown means nothing shows either way: there was no current data, or data could not be read. It is never "good", and the certificate may well have been revoked.

- An error matching `validate.ErrRevocationUnknown` means that this is the *only* thing wrong. It never matches when a signature is bad, a signer is untrusted or a certificate is revoked. `cms`, `xmldsig`, `ades` and `tsp` use the same error.
- Show it as its own state, for example "Signed by alice@example.com; could not check whether the certificate has been revoked". Don't show it as verified, and don't show it as forged.
- `AllowUnknownRevocation` turns the case of *no data* into success. The result still says unknown (`report.Revocation`, or `Signers[i].Revocation`), so check it if you show a status. It never hides a revocation, or data you supplied that could not be read.
- `Revocation: validate.RequireEndEntity` or `validate.RequireNone` asks for less.

## OCSP and time-stamps

Neither package opens a connection: you send the request, usually by HTTP POST, and hand back the response. `online` has clients that do.

### OCSP

```go
func checkRevocation(ctx context.Context, leaf, issuer *pkix.Certificate,
    send func(context.Context, []byte) ([]byte, error)) error {
    nonce := ocsp.NewNonce()
    request, err := ocsp.CreateRequest(issuer, []*pkix.Certificate{leaf}, &ocsp.RequestOptions{Nonce: nonce})
    if err != nil {
        return err
    }
    response, err := send(ctx, request)
    if err != nil {
        return err
    }
    // A nil error means that an authorised responder says "good", now.
    status, err := ocsp.Verify(response, leaf, issuer, &ocsp.VerifyOptions{Nonce: nonce})
    if err != nil {
        return fmt.Errorf("status %v: %w", status.Status, err)
    }
    return nil
}
```

The issuer is taken on your word; no path to it is built. To validate a whole path with OCSP answers, put them in `validate.Options.OCSP`.

### Time-stamps

A time-stamp shows that data existed at a time, if you trust the authority.

```go
func stamp(ctx context.Context, data []byte, roots []*pkix.Certificate, crls []*pkix.CRL,
    send func(context.Context, []byte) ([]byte, error)) error {
    client := &tsp.Client{Send: send}
    digest := sha256.Sum256(data)
    token, err := client.Timestamp(ctx, crypto.SHA256, digest[:])
    if err != nil {
        return err
    }
    // The client checked that the token answers the request; trust is decided
    // here.
    report, err := tsp.VerifyToken(token, data, &tsp.VerifyOptions{
        Validate: validate.Options{Anchors: validate.Anchors(roots...), CRLs: crls},
    })
    if err != nil {
        return err
    }
    fmt.Println("existed at", report.Info.Time)
    return nil
}
```

`tsp.Authority` is the other side, for running an authority of your own.

## XML signatures and AdES

### XML signatures

With `VerifyOptions.Keys` you name the public keys you trust; with `Roots`, certificate authorities.

```go
func signXML(key *ecdsa.PrivateKey) error {
    signed, err := xmldsig.Sign([]byte("<order><total>100</total></order>"), xmldsig.Signer{Key: key}, nil)
    if err != nil {
        return err
    }
    res, err := xmldsig.Verify(signed, &xmldsig.VerifyOptions{
        Keys:          []crypto.PublicKey{key.Public()},
        MustCoverRoot: true,
    })
    if err != nil {
        return err
    }
    // Read from what was signed, never by parsing the file again.
    order := res.Signatures[0].References[0].Element
    total, _ := order.Child("", "total")
    fmt.Println(total.Text())
    return nil
}
```

A valid signature need not cover what you are about to read. Read signed values from the references, as above, or ask `Covers`; set `MustCoverRoot` or `MustCover` to require coverage. A `Resolver` for external references receives URIs chosen by whoever wrote the document: don't open files or connections for them blindly.

### AdES

`ades` makes and verifies XAdES, CAdES and ASiC signatures of the ETSI levels B-B to B-LTA.

```go
func signXAdES(ctx context.Context, invoice []byte, id *pkix.Identity, roots []*x509.Certificate, crls []*pkix.CRL) error {
    certificate, err := id.Certificate.X509()
    if err != nil {
        return err
    }
    signed, err := ades.SignXAdES(ctx, invoice, xmldsig.Signer{Key: id.PrivateKey, Certificate: certificate}, nil)
    if err != nil {
        return err
    }
    res, err := ades.VerifyXAdES(signed, &ades.VerifyOptions{Roots: roots, CRLs: crls})
    if err != nil {
        return err
    }
    s := res.Signatures[0]
    total := res.Document.Root().Children()[0]
    fmt.Println(s.Indication, s.Level, s.Covers(total))
    return nil
}
```

`Indication` is `TOTAL-PASSED`, `TOTAL-FAILED` or `INDETERMINATE`; the last is never a pass. A nil error does not say that the signature signs what matters to you: ask `Covers`. No extended key usage is asked of the signer, so any signing certificate under your roots passes, a TLS server's included.

Levels above B-B need `Timestamper` (a `*tsp.Client` is one), and B-LT and B-LTA also `Validation`. For EU qualified status, verify against `VerifyOptions.TrustedLists` in place of `Roots`. `ades.SignCAdES` and `ades.VerifyCAdES` are the CMS equivalents.

## age, minisign, SSH and Sigstore

**age** detects alteration and truncation, but does not say who wrote a file: anyone who knows the recipient can encrypt to it. `age.GenerateIdentity` makes a key, `age.Passphrase` encrypts to a passphrase. While streaming, a damaged or cut file is found only when the damage is reached, so keep the output aside until the end:

```go
func sealFile(dst io.Writer, src io.Reader, to age.Recipient) error {
    return age.Encrypt(dst, src, []age.Recipient{to}, nil)
}
```

```go
func openFile(path string, src io.Reader, identity age.Identity) error {
    out, err := os.CreateTemp(filepath.Dir(path), "partial-*")
    if err != nil {
        return err
    }
    defer os.Remove(out.Name()) // does nothing after the rename
    defer out.Close()
    if err := age.Decrypt(out, src, identity); err != nil {
        return err
    }
    if err := out.Close(); err != nil {
        return err
    }
    return os.Rename(out.Name(), path)
}
```

**minisign** signs files with Ed25519 and a signed "trusted comment". `signify` is the same idea in OpenBSD's format.

```go
func signRelease(release []byte) error {
    key, err := minisign.GenerateKey()
    if err != nil {
        return err
    }
    sig, err := minisign.Sign(bytes.NewReader(release), key, &minisign.SignOptions{TrustedComment: "version 1"})
    if err != nil {
        return err
    }
    v, err := minisign.Verify(sig, bytes.NewReader(release), key.Public(), nil)
    if err != nil {
        return err
    }
    fmt.Println(v.TrustedComment)
    return nil
}
```

**SSH signatures** are those of `ssh-keygen -Y`. The namespace keeps a signature made for one use from being accepted for another.

```go
func signSSH(release []byte, signer crypto.Signer, allowedSigners []byte) error {
    signature, err := sshsig.Sign(bytes.NewReader(release), signer, "file", nil)
    if err != nil {
        return err
    }
    // The format of the file ssh-keygen -Y verify takes.
    allowed, err := sshsig.ParseAllowedSigners(allowedSigners)
    if err != nil {
        return err
    }
    _, err = sshsig.Verify(signature, bytes.NewReader(release), "file", "alice@example.com", allowed, nil)
    return err
}
```

**Sigstore** bundles are verified offline; this module does not sign them. You supply the trusted root and keep it current, and you name the identity you expect. A bundle may be any attestation about the artifact, a failed test result included: when `report.PayloadType` is set, check it and `report.PredicateType`.

```go
func checkBundle(bundle, artifact, trustedRoot []byte, workflow string) error {
    root, err := sigstore.ParseTrustedRoot(trustedRoot, policy.Limits{})
    if err != nil {
        return err
    }
    report, err := sigstore.Verify(bundle, artifact, root, sigstore.Identity{
        Subject: workflow,
        Issuer:  "https://token.actions.githubusercontent.com",
    })
    if err != nil {
        return err
    }
    fmt.Println("signed at", report.Time)
    return nil
}
```

## Keys held elsewhere

Wherever a private key is wanted, the standard interfaces do: `crypto.Signer`, `crypto.Decrypter`, and `onecrypto.KeyAgreer` for ECDH and KEM keys. So a key can live in:

- **gpg-agent or ssh-agent**: package `agent`.
- **a cloud service**: `online/azurekv` for Azure Key Vault, `online/csc` for signing services of the Cloud Signature Consortium, or your own `crypto.Signer`.
- **a smartcard, HSM, or the Windows or macOS key store**: `recursiveai.org/go/onecrypto/hwkeys`, a module of its own that you add separately. It uses `unsafe` to call the platform's libraries; the main module doesn't.

```go
func signWithAgent(ctx context.Context, pub crypto.PublicKey, release io.Reader) ([]byte, error) {
    ssh := agent.NewSSH(agent.SSHOptions{Socket: agent.SSHSocketFromEnvironment()})
    key, err := ssh.Key(ctx, pub)
    if err != nil {
        return nil, err
    }
    return sshsig.Sign(release, key, "file", nil)
}
```

An ssh-agent signs messages, not digests: its RSA and ECDSA keys work where this module has the whole message, but not where only a digest exists.

### Signing in two steps

When the signature comes later, from another machine or after an approval, prepare the message, keep the state (it holds no secret) and complete it.

```go
func signInTwoSteps(content []byte, certificate *x509.Certificate,
    elsewhere func(digest []byte, hash crypto.Hash) ([]byte, error)) ([]byte, error) {
    signers := []cms.Signer{{Certificate: certificate}} // no Key
    prepared, err := cms.Prepare(bytes.NewReader(content), signers, &cms.SignOptions{Detached: true})
    if err != nil {
        return nil, err
    }
    state, err := prepared.MarshalBinary() // store it until the signature arrives
    if err != nil {
        return nil, err
    }
    tbs := prepared.ToBeSigned()[0]
    signature, err := elsewhere(tbs.Digest, tbs.Hash)
    if err != nil {
        return nil, err
    }
    restored, err := cms.ParsePrepared(state, policy.Limits{})
    if err != nil {
        return nil, err
    }
    var message bytes.Buffer
    err = restored.Complete(&message, nil, [][]byte{signature})
    return message.Bytes(), err
}
```

`openpgp.PrepareDetached`, `xmldsig.Prepare`, `ades.PrepareXAdES` and `pkix.Prepared` do the same for their formats, and `onecrypto.PrepareSignature` for a bare signature.

## Policy, limits and errors

### Algorithm policy

`policy.Standard()` is what nil means. `Strict()` refuses what Standard only flags, such as SHA-1 and CBC. `CNSA2()` writes only ML-DSA-87, ML-KEM-1024, AES-256 and SHA-384 or SHA-512, and still reads other sound algorithms, flagged; you need keys of those kinds (for OpenPGP, `GenerateOptions.Type: openpgp.MLDSA87Ed448`). Put the policy in the `Policy` field of a call's options. Flagged algorithms appear in the results' `Warnings`.

Limits bound the work and memory spent on untrusted input. They have defaults; lower them to what your input really needs. Functions that take no policy take `policy.Limits` directly, and `policy.Limits{}` means the defaults.

```go
func strictOptions(roots []*x509.Certificate) (*cms.VerifyOptions, error) {
    p := policy.Strict() // or policy.Standard(), policy.CNSA2()
    p.Limits.MaxContentSize = 32 << 20
    p.Limits.MaxSigners = 4
    return &cms.VerifyOptions{Roots: roots, Policy: p}, nil
}
```

### Password-protected files

A protected file says how much work and memory opening it takes, and your program does that work before it can tell whether the passphrase is right. At the defaults, one file can cost about 50 seconds of CPU and up to 2 GiB of memory (a PKCS #12 file, which can use two kinds of derivation, about a minute). The file decides, up to the limit. Honest files cost far less: most keys from common tools a fraction of a second, age and minisign passphrase files a few seconds at most. For files from others, lower the limit:

| Reading | Option that lowers the cost |
|---|---|
| `onecrypto.Load`, `pkcs8`, `pkcs12`, minisign keys | `policy.Limits`: `MaxPBKDF2Iterations`, `MaxScryptWork`, `MaxKDFMemory` |
| OpenSSH and signify keys | `policy.Limits`: `MaxBcryptRounds` |
| CMS password recipients | `Policy.Limits.MaxPBKDF2Iterations` |
| age passphrase files | `age.Passphrase.MaxWorkFactor` |
| OpenPGP decryption with Argon2 | `openpgp.DecryptOptions.Argon2` |

Limits that are too low refuse honest files with `ErrLimit`: this library writes PKCS #8 keys with 600,000 PBKDF2 iterations, for example.

These limits are per file or per call, and `Load` applies them to each protected item. `inventory.Scan`, which may try a password on many files, also has one total for the whole scan, `Options.MaxPasswordWork`: by default about one file's worst case, enough for 64 keys made with common tools. What no longer fits is not opened; the report still lists it, with an issue of kind `LimitExceeded`.

### FIPS mode

```go
func fipsPolicy() (*policy.Policy, error) {
    p := policy.Standard()
    p.FIPS = true
    // Fails when the program does not run in FIPS 140-3 mode.
    return p, p.CheckFIPS()
}
```

With `FIPS` set, only what the Go Cryptographic Module provides is allowed; everything implemented in this module, the post-quantum signatures included, is refused. The setting limits what the policy is asked: an operation that consults no policy is not limited by it. It validates and certifies nothing.

### Errors

Test with `errors.Is` against the categories of the root package: `ErrFormat`, `ErrUnsupported`, `ErrLimit`, `ErrPolicy`, `ErrTampered`, `ErrWrongKey`, `ErrPassphrase` and `ErrKeyUnavailable`. `errors.As` gives the detail. Errors of your readers and writers pass through.

`ErrDecryption` matches both `ErrWrongKey` and `ErrTampered`, on purpose: telling an attacker which it was would help them. Test the more specific errors first:

```go
func describe(err error) string {
    var refused *policy.Error
    switch {
    case err == nil:
        return "ok"
    case errors.Is(err, validate.ErrRevocationUnknown): // before ErrPolicy
        return "revocation not checked"
    case errors.As(err, &refused):
        return "refused by policy: " + refused.Error()
    case errors.Is(err, onecrypto.ErrDecryption): // before ErrWrongKey, ErrTampered
        return "cannot decrypt: wrong key or altered data"
    case errors.Is(err, onecrypto.ErrPassphrase):
        return "passphrase missing or wrong"
    case errors.Is(err, onecrypto.ErrTampered):
        return "integrity or signature check failed"
    case errors.Is(err, onecrypto.ErrWrongKey):
        return "no key or certificate fits"
    case errors.Is(err, onecrypto.ErrPolicy):
        return "not trusted or not allowed"
    case errors.Is(err, onecrypto.ErrUnsupported):
        return "not supported"
    case errors.Is(err, onecrypto.ErrLimit):
        return "over a resource limit"
    case errors.Is(err, onecrypto.ErrFormat):
        return "malformed"
    }
    return "I/O or other error: " + err.Error()
}
```

## Safety

### CBC content and padding oracles

AES-CBC has no integrity protection. If someone can send your program altered messages and learn whether decryption failed (an error, a reply, a difference in timing), or see any of the output, they can decrypt other data under the same key byte by byte. A mail client that shows or loads what it decrypted can leak it too. Set `AllowUnauthenticated` only where neither can happen, for example for your own stored mail, and treat the plaintext as possibly altered even then. New CMS messages are written with AES-GCM unless you choose otherwise.

The same care applies to RSA PKCS #1 v1.5 key transport: it is written only if you set `Recipient.PKCS1v15`, and `DecryptOptions.RefusePKCS1v15` refuses to read it.

### Streaming output before the last check

A streaming call can't hold everything back until it has checked it:

| Call | What you hold before a nil error (or `io.EOF`) |
|---|---|
| `cms.Verify` | content not yet verified |
| `cms.Decrypt`, CBC | plaintext not verified, and success proves no integrity either |
| `cms.Decrypt`, GCM | nothing, unless `ReleaseUnverified` is set: then unverified plaintext |
| `openpgp.Verify`, `openpgp.VerifyCleartext`, `openpgp.Decrypt` | content not yet verified |
| `age.Decrypt`, `age.NewReader` | authentic data that may be incomplete |

On any error, discard the output, and act on none of it before then. The `Bytes` forms of these calls return no content with an error.

### Not constant time by design

Some algorithms read memory at addresses that depend on a secret, so someone who can watch the machine's caches or memory timing may learn about it:

- scrypt (also age passphrases), Argon2d and the later passes of Argon2id, and bcrypt-pbkdf (OpenSSH and signify passphrases);
- Blowfish, CAST5 and RC2, which are there only to read old data.

### No independent audit

This library has not had an independent security audit. The code here that implements algorithms itself, including all the post-quantum code outside what the standard library provides, is not part of the Go Cryptographic Module.
