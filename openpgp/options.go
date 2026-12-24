package openpgp

import (
	"crypto"
	"io"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/argon2"
	"recursiveai.org/go/onecrypto/openpgp/packet"
	"recursiveai.org/go/onecrypto/policy"
)

// PassphraseFunc returns the passphrase of a locked key. It may be called once
// for each key tried. The library does not keep or change the slice.
type PassphraseFunc func(key *Key) ([]byte, error)

// Signer is one signer of new data.
type Signer struct {
	// Certificate is the signer's certificate, required.
	Certificate *Certificate
	// Subkey selects the key of the certificate to sign with. Nil means the
	// newest valid signing key.
	Subkey *Key
	// Key signs in place of the certificate's secret data: a private key held
	// in a token, an agent or a service. It must belong to the key that Subkey
	// selects.
	Key crypto.Signer
	// Hash is the digest algorithm. Zero means the default for the key.
	// SHA-1 and MD5 are never written.
	Hash crypto.Hash
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (Signer) String() string { return "openpgp.Signer" }

// GoString does the same for %#v.
func (v Signer) GoString() string { return v.String() }

// SignOptions configures signing. The zero value is usable.
type SignOptions struct {
	// Armor writes ASCII armor. Cleartext signatures are always armored.
	Armor bool
	// Revokers are certificates of designated revokers of the signers'
	// certificates. See [Key.State].
	Revokers Keyring
	// intended are the recipients that signatures inside an encrypted message
	// name, each as a key version octet and a fingerprint.
	intended [][]byte
	// LibrePGP allows signing with version 5 keys, whose signatures only
	// implementations of LibrePGP read.
	LibrePGP bool
	// Text makes a signature of canonical text, in which every line ends in
	// CR LF, instead of one of the octets.
	Text bool
	// FileName and ModTime go into the literal data packet of an inline
	// signature, where nothing protects them.
	FileName string
	ModTime  time.Time
	// Passphrase unlocks secret keys.
	Passphrase PassphraseFunc
	// Time is the creation time of the signatures. Zero means now.
	Time   time.Time
	Policy *policy.Policy
	// Rand replaces crypto/rand, for tests only. A predictable source
	// destroys the security of the signature.
	Rand io.Reader
}

// VerifyOptions says whom to trust and at what time.
type VerifyOptions struct {
	// Signers are the trusted signers: a signature by one of them, checked and
	// judged, is accepted, and one by any other key is not. Put here only
	// certificates whose owners the caller has established. This is not the
	// Certificates field of package cms, which holds untrusted certificates
	// that must still be shown to lead to a trusted root.
	Signers Keyring
	// Revokers are certificates of designated revokers that are not to be
	// trusted as signers. Those among Signers serve as well. See
	// [Key.State].
	Revokers Keyring
	// AllSignatures requires every signature to be valid. By default one valid
	// signature is enough, provided none is Invalid, so that a signature of
	// an unknown key or algorithm next to a good one does no harm.
	AllSignatures bool
	// Time is the present: signatures made after it are rejected, and weak
	// algorithms are judged at it. Zero means now. A signing key is judged at
	// the creation time of its signature.
	Time time.Time
	// Policy judges algorithms and keys and sets the limits. Nil means
	// policy.Standard.
	Policy *policy.Policy
	// EncryptedTo is the primary key fingerprint of the certificate that the
	// signed data was encrypted to. A signature may name its intended
	// recipients (RFC 9580 5.2.3.36), so that it cannot be passed on as if it
	// were meant for someone else: it is rejected unless the certificate the
	// content was encrypted to is one of them. [Decrypt] knows it when a
	// private key opens the message. Set it for a signature found in content
	// that was decrypted earlier, as in PGP/MIME, from
	// [DecryptResult.EncryptedTo], or when decrypting with a session key or a
	// password. Never set it for content that did not arrive encrypted.
	EncryptedTo []byte
}

// Status is the judgement of one signature. The zero value is not valid.
type Status uint8

// The statuses.
const (
	// StatusInvalid means the signature does not check.
	StatusInvalid Status = iota
	// StatusValid means a sound signature of a usable key of one of the
	// given certificates.
	StatusValid
	// StatusNoKey means no given certificate has the signing key.
	StatusNoKey
	// StatusKeyNotValid means the key was expired, revoked, unbound or not
	// allowed to sign.
	StatusKeyNotValid
	// StatusRejected means the signature is refused: a weak digest, a key the
	// policy refuses, its own expiry, or a creation time in the future. It
	// is also the status of a signature left unchecked because a message has
	// more of them than are hashed: see [Verify].
	StatusRejected
	// StatusUnsupported means the version or an algorithm is not implemented.
	StatusUnsupported
)

// String returns a short lower-case name.
func (s Status) String() string {
	switch s {
	case StatusValid:
		return "valid"
	case StatusNoKey:
		return "no-key"
	case StatusKeyNotValid:
		return "key-not-valid"
	case StatusRejected:
		return "rejected"
	case StatusUnsupported:
		return "unsupported"
	}
	return "invalid"
}

// Signature is the outcome for one signature of a message.
type Signature struct {
	Status Status
	// Packet is the signature as read. What it claims is proven only when the
	// signature is valid.
	Packet *packet.Signature
	// Signer and Key are the certificate and the key that the signature
	// checks against. Both are nil when no given key made it. When several
	// certificates of that primary key were given, Signer is a new one holding
	// what all of them hold.
	Signer *Certificate
	Key    *Key
	// Created is the creation time the signature states.
	Created time.Time
	// Warnings lists weak algorithms that were accepted.
	Warnings []policy.Decision
	// UncheckedRevocation is KeyState.UncheckedRevocation for the signing
	// key.
	UncheckedRevocation bool
	// Err is a *SignatureError saying why Status is not StatusValid.
	Err error
}

// SignatureError says why a signature was not accepted.
type SignatureError struct {
	Status Status
	Reason string
	// Err matches one of the onecrypto error categories.
	Err error
}

func (e *SignatureError) Error() string {
	return "openpgp: signature " + e.Status.String() + ": " + e.Reason
}

// Unwrap returns the category.
func (e *SignatureError) Unwrap() error { return e.Err }

// Result is the outcome of verification.
type Result struct {
	// Signatures has one entry for each signature, in packet order.
	Signatures []*Signature
	// Format is the format octet of the literal data, 'b' or 'u'. No signature
	// covers it, the file name or the time.
	Format byte
	// FileName and ModTime come from the literal data of an inline signed
	// message. No signature covers them.
	FileName string
	ModTime  time.Time
	// IgnoredKeyBlocks is the number of PGP PUBLIC KEY BLOCK armored blocks
	// that a detached signature file holds after a signature. Their keys are
	// not read, and no signature counts because of them.
	IgnoredKeyBlocks int
}

// Valid returns the signatures that are valid, in the order of Signatures.
// Verification succeeds when one signature is valid even if others are by
// unknown, expired or revoked keys, so take the signer from here rather than
// from Signatures[0].
func (r *Result) Valid() []*Signature {
	var out []*Signature
	for _, s := range r.Signatures {
		if s.Status == StatusValid {
			out = append(out, s)
		}
	}
	return out
}

// SessionKey is the symmetric key of one encrypted message. It is as secret
// as the message.
type SessionKey struct {
	// Cipher is 0 when the message does not say, as with version 6 key
	// packets, whose data packet names the cipher.
	Cipher packet.CipherAlgorithm
	Key    []byte `json:"-"`
	// EncryptedTo is the primary key fingerprint of the certificate the key
	// was opened for, when a private key opened it. Keep it with a stored
	// session key: without it, decrypting again rejects signatures that name
	// their intended recipients. See [VerifyOptions.EncryptedTo].
	EncryptedTo []byte
}

// String does not show the key.
func (SessionKey) String() string { return "openpgp.SessionKey" }

// GoString does not show the key.
func (SessionKey) GoString() string { return "openpgp.SessionKey" }

// DecryptionKey is a private key held outside a certificate's secret data.
type DecryptionKey struct {
	// Subkey is the public encryption key it belongs to.
	Subkey *Key
	// Decrypter serves RSA keys, Agreer ECDH and X25519 keys. Their errors are
	// passed on only when they match onecrypto.ErrKeyUnavailable.
	Decrypter crypto.Decrypter
	Agreer    onecrypto.KeyAgreer
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (DecryptionKey) String() string { return "openpgp.DecryptionKey" }

// GoString does the same for %#v.
func (v DecryptionKey) GoString() string { return v.String() }

// DecryptOptions configures decryption. Keys are given to Decrypt itself.
type DecryptOptions struct {
	// Passphrase unlocks secret keys.
	Passphrase PassphraseFunc
	// Passwords are tried on password-encrypted messages.
	Passwords [][]byte `json:"-"`
	// External are keys held in tokens, agents or services.
	External []DecryptionKey
	// SessionKey decrypts with a key already known, without any private key.
	SessionKey *SessionKey
	// ExportSessionKey asks for the session key in the result.
	ExportSessionKey bool
	// Verify, when set, checks signatures inside the message, and its absence
	// of a valid one is an error. Nil reports no signatures and checks none.
	Verify *VerifyOptions
	// AllowUnauthenticated reads data without integrity protection (the
	// Symmetrically Encrypted Data packet), which anyone can alter without
	// notice. Set it only to recover old messages. With it, a DecryptionKey
	// whose answers differ between processes can show in the output whether a
	// session key packet opened.
	AllowUnauthenticated bool
	// AllowUnencrypted also reads a signed or literal message that is not
	// encrypted at all. The result says so in Protection.
	AllowUnencrypted bool
	// Argon2 bounds the cost of Argon2 passphrase hashing. Zero fields mean
	// the defaults of the argon2 package.
	Argon2 argon2.Limits
	// Policy also sets the limits: MaxRecipients bounds the session key
	// packets, MaxPackets the packets read, and MaxDepth, when below 4, the
	// compressed packets one inside another.
	Policy *policy.Policy
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (DecryptOptions) String() string { return "openpgp.DecryptOptions" }

// GoString does the same for %#v.
func (v DecryptOptions) GoString() string { return v.String() }

// Protection says how the data of a message was protected against alteration.
type Protection uint8

// The protections.
const (
	// ProtectionNone is the data packet without any: it may have been altered.
	ProtectionNone Protection = iota
	// ProtectionMDC is version 1 data with a Modification Detection Code.
	ProtectionMDC
	// ProtectionOCB is the OCB Encrypted Data packet of LibrePGP.
	ProtectionOCB
	// ProtectionAEAD is version 2 data (RFC 9580 5.13.2).
	ProtectionAEAD
	// NotEncrypted is a message that was not encrypted.
	NotEncrypted
)

// String returns a short lower-case name.
func (p Protection) String() string {
	switch p {
	case ProtectionMDC:
		return "mdc"
	case ProtectionOCB:
		return "ocb"
	case ProtectionAEAD:
		return "aead"
	case NotEncrypted:
		return "not-encrypted"
	}
	return "none"
}

// DecryptResult says how a message was decrypted.
type DecryptResult struct {
	Result
	Protection Protection
	// RecipientKey is the key that opened the message, nil for a password or
	// a supplied session key.
	RecipientKey *Key
	// EncryptedTo is the primary key fingerprint of the certificate the
	// message was encrypted to: that of RecipientKey, or what
	// SessionKey.EncryptedTo said. Nil when neither is known.
	EncryptedTo []byte
	// SessionKey is set when DecryptOptions.ExportSessionKey was.
	SessionKey *SessionKey
}

// MessageFormat is the form of encrypted data.
type MessageFormat uint8

// The message formats.
const (
	// FormatAuto is FormatSEIPD2 when every recipient reads it, and
	// FormatSEIPD1 otherwise.
	FormatAuto MessageFormat = iota
	// FormatSEIPD1 is CFB with a Modification Detection Code (RFC 9580
	// 5.13.1).
	FormatSEIPD1
	// FormatSEIPD2 is AEAD encryption (RFC 9580 5.13.2).
	FormatSEIPD2
	// FormatLibrePGP is the OCB Encrypted Data packet of LibrePGP, which only
	// its implementations read. It is never chosen by itself.
	FormatLibrePGP
)

// EncryptOptions configures encryption. The zero value is usable.
type EncryptOptions struct {
	// Passwords add password recipients.
	Passwords [][]byte `json:"-"`
	// Hidden are recipients whose key IDs are left out of the message;
	// HideRecipients leaves out those of all.
	Hidden         Keyring
	HideRecipients bool
	// ClassicalOnly names recipients, also listed as such, whose classical
	// encryption key is used although they have a post-quantum one. A message
	// to such a key can be read by whoever breaks its curve later.
	ClassicalOnly Keyring
	// Signers sign inside the encryption.
	Signers []Signer
	// NoIntendedRecipients leaves out of those signatures the recipients they
	// are meant for (RFC 9580 5.2.3.36). By default they are named, so that no
	// recipient can pass the signed content on to others as if it were meant
	// for them. Nobody is named when the message has a password, a hidden
	// recipient, or more than 256 recipients: a signature that names some
	// would be rejected by the others, and naming a hidden one would reveal
	// it.
	NoIntendedRecipients bool
	// Sign configures those signatures. Its FileName, ModTime and Text apply to
	// the literal data with or without signers.
	Sign SignOptions
	// Armor writes ASCII armor.
	Armor bool
	// Cipher and AEAD override what the recipients' preferences select.
	Cipher packet.CipherAlgorithm
	AEAD   packet.AEADAlgorithm
	// Compression compresses inside the encryption: ZIP or ZLIB. The length
	// of compressed data says something about its content, so leave it off
	// where a sender of part of the content can watch the sizes.
	Compression packet.CompressionAlgorithm
	// Format selects the form of the encrypted data.
	Format MessageFormat
	// Revokers are certificates of designated revokers of the recipients'
	// certificates, beside the recipients themselves. See [Key.State].
	Revokers Keyring
	// S2KCount is the coded count of the iterated hashing of passwords in
	// version 1 and LibrePGP messages (RFC 9580 3.7.1.3). Zero means 255, the
	// most; below 96 is refused.
	S2KCount uint8
	// OnSessionKey, when set, is given the session key of the message after it
	// has been written. It is as secret as the message.
	OnSessionKey func(SessionKey)
	// Time selects the recipients' keys. Zero means now.
	Time   time.Time
	Policy *policy.Policy
	// Rand replaces crypto/rand, for tests only. A predictable source
	// destroys the security of the encryption.
	Rand io.Reader
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (EncryptOptions) String() string { return "openpgp.EncryptOptions" }

// GoString does the same for %#v.
func (v EncryptOptions) GoString() string { return v.String() }

// KeyType selects the algorithms of a generated certificate.
type KeyType uint8

// The key types.
const (
	// Curve25519 is Ed25519 for signing and X25519 for encryption.
	Curve25519 KeyType = iota
	// Curve448 is Ed448 and X448.
	Curve448
	RSA3072
	RSA4096
	NISTP256
	NISTP384
	NISTP521
	// Curve25519Legacy is EdDSA and ECDH over Curve25519 as version 4 keys
	// used them before RFC 9580, for software that reads nothing newer.
	Curve25519Legacy
	// MLDSA65Ed25519 signs with ML-DSA-65 and Ed25519 together and encrypts
	// with ML-KEM-768 and X25519 (RFC 9980). This and the other post-quantum
	// types make version 6 keys, which much software does not read yet.
	MLDSA65Ed25519
	// MLDSA87Ed448 is ML-DSA-87 and Ed448, with ML-KEM-1024 and X448.
	MLDSA87Ed448
	// SLHDSA128s signs with SLH-DSA-SHAKE-128s and encrypts with ML-KEM-768
	// and X25519. SLH-DSA signatures are large and slow to make.
	SLHDSA128s
	// SLHDSA128f is SLH-DSA-SHAKE-128f, with ML-KEM-768 and X25519.
	SLHDSA128f
	// SLHDSA256s is SLH-DSA-SHAKE-256s, with ML-KEM-1024 and X448.
	SLHDSA256s
	// MLKEM768X25519 is for encryption subkeys only, also of version 4 keys.
	MLKEM768X25519
	// MLKEM1024X448 is for encryption subkeys only.
	MLKEM1024X448
)

// GenerateOptions configures key generation.
type GenerateOptions struct {
	// UserIDs are certified by the new key; the first is the primary one.
	UserIDs []string
	// Version is 4 or 6. Zero means 4, which more software reads, or 6 for
	// the post-quantum types.
	Version int
	// Type is the kind of key to make. The zero value is Curve25519 under
	// every policy: one that refuses it, as [policy.CNSA2] does, makes
	// [Generate] fail, and MLDSA87Ed448 is the type to name for that policy.
	Type KeyType
	// Lifetime sets when the keys expire. Zero means never.
	Lifetime time.Duration
	// Passphrase encrypts the secret keys. Nil leaves them unprotected.
	Passphrase []byte `json:"-"`
	// Time is the creation time. Zero means now.
	Time   time.Time
	Policy *policy.Policy
	// SigningOnly leaves out the encryption subkey.
	SigningOnly bool
	// PrimaryKey is a key held elsewhere to make a certificate for, in place
	// of generating keys; Type, Passphrase and SigningOnly are then ignored.
	PrimaryKey crypto.Signer
	// Usage is what the primary key may do besides certifying. A generated
	// one also signs.
	Usage Usage
	// Rand replaces crypto/rand, for tests only.
	Rand io.Reader
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (GenerateOptions) String() string { return "openpgp.GenerateOptions" }

// GoString does the same for %#v.
func (v GenerateOptions) GoString() string { return v.String() }

// EditOptions configures a change to a certificate that the primary key has
// to sign.
type EditOptions struct {
	Passphrase PassphraseFunc
	// Key signs in place of the primary key's secret data.
	Key    crypto.Signer
	Time   time.Time
	Policy *policy.Policy
	// LibrePGP allows signing with a version 5 primary key.
	LibrePGP bool
	// Primary makes the user ID that AddUserID adds the primary one.
	Primary bool
	// Expires is when the subkey that AddSubkey makes expires. Zero means
	// never.
	Expires time.Time
	// NewPassphrase protects the subkey that AddSubkey makes. When nil and
	// the certificate is protected, Passphrase is asked for the primary key's.
	NewPassphrase []byte `json:"-"`
	// NoNewSubkey keeps Refresh from adding an encryption subkey.
	NoNewSubkey bool
	// Certification says how Certify signs.
	Certification *Certification
	// Rand replaces crypto/rand, for tests only.
	Rand io.Reader
}

// String shows the name of the type and none of its fields, some of which
// may be secret.
func (EditOptions) String() string { return "openpgp.EditOptions" }

// GoString does the same for %#v.
func (v EditOptions) GoString() string { return v.String() }

// RevocationReason is why something is revoked (RFC 9580 5.2.3.31).
type RevocationReason struct {
	// Code is 0 (no reason), 1 (superseded), 2 (compromised), 3 (retired) or
	// 32 (user ID no longer valid). Only 1, 3 and 32 leave what was signed
	// before the revocation valid.
	Code uint8
	Text string
}
