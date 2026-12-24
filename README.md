# onecrypto

**A Go library for signed and encrypted mail, documents, certificates and keys.** It reads, writes and verifies
S/MIME (CMS), OpenPGP, X.509, PKCS#12, signed XML and PDF, age and SSH signatures, with post-quantum algorithms
included. It is pure Go, without cgo.

This is a cryptography library. It has nothing to do with cryptocurrency.

```
go get recursiveai.org/go/onecrypto
```

It needs Go 1.24 or later.

Encrypting to an OpenPGP key, with `import "recursiveai.org/go/onecrypto/openpgp"`:

```go
alice, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"Alice <alice@example.com>"}})
if err != nil {
	log.Fatal(err)
}
public, err := alice.WithoutSecrets() // the half that others get
if err != nil {
	log.Fatal(err)
}
message, err := openpgp.EncryptBytes([]byte("hello"), openpgp.Keyring{public}, nil)
if err != nil {
	log.Fatal(err)
}
plain, _, err := openpgp.DecryptBytes(message, openpgp.Keyring{alice}, nil)
if err != nil {
	log.Fatal(err)
}
fmt.Println(string(plain)) // hello
```

## Why onecrypto

Go's standard library has the basic algorithms and certificates, but not the message formats built on them. Those
usually come from a separate package each, with different keys, errors and limits.

- **One library for all of them.** The formats share the same keys, errors, limits and rules about which algorithms
  are acceptable.
- **Verification says what it found.** You get each signer, the algorithms, the certificate path and the revocation
  status, with reasons. If revocation could not be checked, the result says so and does not pass by default.
- **Careful defaults.** Decryption refuses content that could have been altered unnoticed, unless you ask for it.
  Outdated algorithms are flagged when read, and the few that can still be written have to be asked for by name.
- **Keys can stay where they are.** Sign with a key in memory, gpg-agent, ssh-agent or a remote signing service. The
  separate [`hwkeys`](hwkeys) module adds smartcards and the Windows and macOS key stores.
- **Fast for pure Go.** In 110 of 134 measured operations it is level with or faster than another Go library doing the
  same work without assembly. Libraries with assembly are faster at basic ciphers, curves and post-quantum algorithms.
  [All results](docs/performance.md)
- **Checked against others' work.** Its tests use published vectors from NIST, the RFCs and Wycheproof, and exchange
  files with OpenSSL. Every parser is fuzzed.
- **Made for untrusted input.** Every parser has limits on memory and work, which you can change. Only the `online` and `agent` packages and
  the command-line tool open connections.

The main module needs only the standard library. Signing and verifying PDF files is a separate module, [`pdf`](pdf),
because it adds our PDF library, [onepdf](https://github.com/recursive-ai-oss/onepdf-go).

**onecrypto has not been independently audited.**

onecrypto has a sister for .NET, [OneCrypto for C#](https://github.com/recursive-ai-oss/onecrypto-csharp). One
difference: the Go library cannot sign with DSA keys for SSH. It only checks existing signature blobs and certificates
made with them, and refuses such signature files (`sshsig`).

## More

- [Guide](docs/guide.md): which package to use, and worked examples for S/MIME, OpenPGP, certificates, XML signatures,
  age, SSH and Sigstore
- [Speed](docs/performance.md): every measured operation, with the ones where onecrypto is slower and why

## Licence

MIT OR Apache-2.0, © Recursive AI, LLC. Notices for third-party test data are in
[THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).
