// Package hwkeys uses the keys and certificates held in PKCS #11 tokens (smart
// cards, USB tokens and hardware security modules) and the private keys that
// Windows and macOS hold for their users.
//
// A private key never leaves its token. The keys here implement crypto.Signer,
// and where the key allows it crypto.Decrypter or onecrypto.KeyAgreer, so they
// work wherever such a key in memory does.
//
//	module, err := hwkeys.Load("/usr/lib/softhsm/libsofthsm2.so")
//	// ...
//	defer module.Close()
//	slot, err := module.Token("signing token")
//	// ...
//	session, err := slot.OpenSession(nil)
//	// ...
//	defer session.Close()
//	err = session.Login(pin)
//	// ...
//	key, err := session.Key(hwkeys.Query{Label: "signing key"})
//	// ...
//	err = cms.Sign(out, content, []cms.Signer{{Key: key, Certificate: cert}}, nil)
//
// # Keys of the operating system
//
// [FindOSKey] gives the private key that the Windows certificate stores or the
// macOS keychain hold for a certificate, and [OpenCNGKey] a Windows CNG key by
// its name. Such a key is closed when done with. No window is allowed unless
// [OSKeyOptions.AllowPrompt] is set; on macOS that covers the prompts of
// keychain files, and a smartcard reached through the system may still ask.
//
//	key, err := hwkeys.FindOSKey(cert, nil)
//	// ...
//	defer key.Close()
//	err = cms.Sign(out, content, []cms.Signer{{Key: key, Certificate: cert}}, nil)
//
// # RSA keys that only decrypt
//
// Reading PKCS #1 v1.5, as S/MIME mail uses it, needs a secret to make a
// stand-in for what cannot be decrypted. It is taken from the key where the key
// decrypts without padding, and never from a signature. The decryption key of a
// smartcard often does not: then give the secret in
// [SessionOptions.StandInSecret] or, for a key of the operating system,
// [OSKeyOptions.StandInSecret].
// cms.RecipientKey.StandInSecret is for other keys and does not reach these.
//
// # The module is trusted code
//
// A PKCS #11 module is a native library that runs inside the program, with all
// of its rights. Load only a module you would link against. Lengths, counts and
// signatures that a module answers with are checked, so that a faulty one gives
// an error instead of a crash, but nothing can defend against a module that
// writes where it should not, reads the program's memory (PINs and plaintexts
// included), blocks for ever or ends the process.
//
// # Platforms
//
// Modules can be loaded on Linux (amd64, arm64), macOS (arm64) and Windows
// (amd64, arm64), without cgo. Elsewhere, Android and iOS included, [Load] returns an
// error that matches onecrypto.ErrUnsupported.
//
// On Linux, a program that imports this package is linked dynamically against
// the GNU C library. When built without cgo, this package supplies the runtime
// hooks that let C code run on Go's threads; a program that also holds another
// package supplying them does not link.
//
// # What the keys do not do
//
// Like a key in memory, a key here signs what it is given: the policy of the
// onecrypto packages, which refuses SHA-1 for new signatures for example, is
// applied by the packages that sign, not by the key.
//
// # Concurrency
//
// Everything here is safe for concurrent use. Calls into one module are made
// one at a time, whatever session or key they come from, because PKCS #11 does
// not let a session be used concurrently and modules are not all safe across
// sessions. A call that waits, for a touch or for a PIN typed on a reader,
// therefore holds up every other use of that module. No call can be cancelled.
//
// The login state belongs to the token, not to a session: logging in or out in
// one session changes all of them (PKCS #11 v3.1 5.6).
package hwkeys
