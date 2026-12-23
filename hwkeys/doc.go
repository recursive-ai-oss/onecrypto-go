// Package hwkeys uses the keys and certificates held in PKCS #11 tokens: smart
// cards, USB tokens and hardware security modules.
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
//	signed, err := cms.Sign(out, content, cms.Signer{Key: key, Certificate: cert}, nil)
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
// (amd64, arm64), without cgo. Elsewhere [Load] returns an error that matches
// onecrypto.ErrUnsupported. On Linux, a program that imports this package is
// linked dynamically against the GNU C library. Without cgo this package
// supplies the hooks that let C code run on Go's threads; a second package in
// the same program that supplies them too makes the link fail, and building
// with CGO_ENABLED=1 avoids that only if it then leaves them to runtime/cgo as
// this one does.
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
