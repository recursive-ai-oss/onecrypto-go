package policy_test

import (
	"crypto"
	"crypto/fips140"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/lms"
	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/xmss"
)

func year(y int) time.Time { return time.Date(y, 6, 1, 0, 0, 0, 0, time.UTC) }

// NIST SP 800-131A: SHA-1 was approved through 2013; the CA/Browser Forum
// ended it on certificates with 2016.
func TestDatedSHA1(t *testing.T) {
	p := policy.Standard()
	for _, c := range []struct {
		use  policy.Use
		year int
		want policy.Verdict
	}{
		{policy.UseVerify, 2005, policy.Accepted}, {policy.UseVerify, 2015, policy.Flagged}, {policy.UseVerify, 2032, policy.Rejected},
		{policy.UseVerifyPKI, 2005, policy.Accepted}, {policy.UseVerifyPKI, 2012, policy.Flagged}, {policy.UseVerifyPKI, 2018, policy.Rejected},
		{policy.UseSign, 2005, policy.Rejected},
	} {
		if got := p.Check(policy.SHA1, c.use, year(c.year)).Verdict; got != c.want {
			t.Errorf("use %d in %d: %v, want %v", c.use, c.year, got, c.want)
		}
	}
}

// NSA CNSA 2.0 approves LMS and XMSS to sign software and firmware only, and
// not the multi-tree forms.
func TestFirmwareSigning(t *testing.T) {
	oneLevel := lms.HSSPublicKey{0, 0, 0, 1, 0}
	twoLevels := lms.HSSPublicKey{0, 0, 0, 2, 0}
	keys := []struct {
		key      crypto.PublicKey
		firmware policy.Verdict
	}{
		{lms.PublicKey{0}, policy.Accepted}, {oneLevel, policy.Accepted}, {twoLevels, policy.Rejected},
		{xmss.PublicKey{0}, policy.Accepted}, {xmss.MTPublicKey{0}, policy.Rejected},
	}
	plain, firmware := policy.CNSA2(), policy.CNSA2()
	firmware.AllowFirmwareSigning()
	for _, k := range keys {
		if got := plain.CheckKey(k.key, policy.UseSign, time.Time{}).Verdict; got != policy.Rejected {
			t.Errorf("%T without the opt-in: %v", k.key, got)
		}
		if got := firmware.CheckKey(k.key, policy.UseSign, time.Time{}).Verdict; got != k.firmware {
			t.Errorf("%T with the opt-in: %v, want %v", k.key, got, k.firmware)
		}
		if got := plain.CheckKey(k.key, policy.UseVerify, time.Time{}).Verdict; got != policy.Flagged {
			t.Errorf("%T verify: %v", k.key, got)
		}
	}
}

func TestSwitches(t *testing.T) {
	var zero policy.Policy
	for name, d := range map[string]policy.Decision{
		"zero cipher": zero.CheckCipher(policy.AES, true, policy.UseEncrypt, time.Time{}),
		"zero tag":    zero.CheckTag(policy.AES256GCM, 16, policy.UseEncrypt, time.Time{}),
		"zero kdf":    zero.CheckKDF(policy.PBKDF2, 1<<20, policy.UseEncrypt, time.Time{}),
		"short tag":   policy.Standard().CheckTag(policy.AES256GCM, 11, policy.UseDecrypt, time.Time{}),
		"long tag":    policy.Permissive().CheckTag(policy.AES256GCM, 17, policy.UseDecrypt, time.Time{}),
		"argon2":      policy.Standard().CheckKDF(policy.Argon2, 1<<30, policy.UseDecrypt, time.Time{}),
		"negative":    policy.Standard().CheckKDF(policy.Scrypt, -1, policy.UseDecrypt, time.Time{}),
		"bare":        policy.Standard().CheckCipher(policy.AES, false, policy.UseDecrypt, time.Time{}),
		"sign md5":    policy.Permissive().Check(policy.MD5, policy.UseSign, time.Time{}),
		"sign cast5":  policy.Permissive().Check(policy.CAST5, policy.UseEncrypt, time.Time{}),
		"unknown use": policy.Standard().Check(policy.SHA256, 99, time.Time{}),
	} {
		if d.Verdict != policy.Rejected || d.Reason == "" || d.Reference == "" {
			t.Errorf("%s: %v %q %q", name, d.Verdict, d.Reason, d.Reference)
		}
	}
	p := policy.Standard()
	p.RefuseLegacyCiphers()
	if err := p.Check(policy.TripleDESCBC, policy.UseDecrypt, time.Time{}).Err(); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error(err)
	}
}

func TestNewKeys(t *testing.T) {
	for name, p := range map[string]*policy.Policy{"standard": policy.Standard(), "strict": policy.Strict(),
		"cnsa2": policy.CNSA2(), "permissive": policy.Permissive()} {
		if _, err := p.NewSigningKey(); err != nil {
			t.Error(name, err)
		}
		if _, err := p.NewDecryptionKey(); err != nil {
			t.Error(name, err)
		}
	}
	p := policy.CNSA2()
	p.NewSignature = policy.Ed25519
	if _, err := p.NewSigningKey(); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error(err)
	}
}

func TestClassify(t *testing.T) {
	for name, want := range map[string]policy.Class{
		"RSA": policy.QuantumVulnerable, "ECDSA": policy.QuantumVulnerable, "X25519": policy.QuantumVulnerable,
		"ML-KEM-768": policy.PostQuantum, "SLH-DSA-SHA2-128s": policy.PostQuantum, "X25519MLKEM768": policy.Hybrid,
		"MLDSA65-Ed25519-SHA512": policy.Hybrid, "AES-256": policy.SymmetricOK, "SHA-256": policy.SymmetricOK,
		"SHA-1": policy.Weak, "3DES": policy.Weak, "mystery": policy.ClassUnknown,
	} {
		if got := policy.Classify(policy.AlgorithmInfo{Name: name}); got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}

// The mode is fixed when a program starts, so the case with it on runs in a
// second copy of the test binary.
func TestFIPS(t *testing.T) {
	p := policy.Standard()
	p.FIPS = true
	if !fips140.Enabled() {
		err := p.Check(policy.SHA256, policy.UseSign, time.Time{}).Err()
		var refused *policy.FIPSError
		if !errors.As(err, &refused) || !refused.Inactive || !errors.Is(p.CheckFIPS(), onecrypto.ErrPolicy) {
			t.Fatal("outside FIPS mode:", err)
		}
		if os.Getenv("POLICY_FIPS_CHILD") != "" {
			t.Fatal("the child is not in FIPS mode")
		}
		child := exec.Command(os.Args[0], "-test.run=^TestFIPS$")
		child.Env = append(os.Environ(), "GODEBUG=fips140=on", "POLICY_FIPS_CHILD=1")
		if out, err := child.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	if err := p.CheckFIPS(); err != nil {
		t.Fatal(err)
	}
	if err := p.Check(policy.SHA256, policy.UseSign, time.Time{}).Err(); err != nil {
		t.Error(err)
	}
	for _, a := range []policy.Algorithm{policy.MD5, policy.ChaCha20Poly1305, policy.MLDSA65, policy.Argon2, policy.X25519, policy.AES128CCM} {
		err := p.Check(a, policy.UseVerify, year(2020)).Err()
		var refused *policy.FIPSError
		var inner *policy.Error
		if !errors.As(err, &refused) || refused.Algorithm != a || !errors.As(err, &inner) || !errors.Is(err, onecrypto.ErrPolicy) {
			t.Error(a, err)
		}
	}
	// Ed25519 is in the module, the composite with ML-DSA is not.
	if _, err := p.NewSigningKey(); !errors.Is(err, onecrypto.ErrPolicy) {
		t.Error(err)
	}
}

func ExamplePolicy_AllowFirmwareSigning() {
	p := policy.CNSA2()
	fmt.Println(p.Check(policy.LMS, policy.UseSign, time.Time{}).Verdict)
	p.AllowFirmwareSigning()
	fmt.Println(p.Check(policy.LMS, policy.UseSign, time.Time{}).Verdict)
	// Output:
	// rejected
	// accepted
}

func ExamplePolicy_RefuseLegacyCiphers() {
	p := policy.Standard()
	fmt.Println(p.Check(policy.TripleDES, policy.UseDecrypt, time.Time{}).Verdict)
	p.RefuseLegacyCiphers()
	fmt.Println(p.Check(policy.TripleDES, policy.UseDecrypt, time.Time{}).Verdict)
	// Output:
	// flagged
	// rejected
}

func ExamplePermissive() {
	d := policy.Permissive().Check(policy.SHA1, policy.UseVerify, time.Time{})
	fmt.Println(d.Verdict, "-", d.Reason)
	// Output: flagged - SHA-1 collisions are practical
}

func ExamplePolicy_CheckCipher() {
	p := policy.Standard()
	fmt.Println(p.CheckCipher(policy.AES, false, policy.UseDecrypt, time.Time{}).Verdict)
	// Output: rejected
}

func ExamplePolicy_CheckTag() {
	fmt.Println(policy.Standard().CheckTag(policy.AES256GCM, 8, policy.UseDecrypt, time.Time{}).Verdict)
	// Output: rejected
}

func ExamplePolicy_CheckKDF() {
	fmt.Println(policy.Standard().CheckKDF(policy.PBKDF2, 5000, policy.UseEncrypt, time.Time{}).Verdict)
	// Output: flagged
}

func ExamplePolicy_CheckFIPS() {
	fmt.Println(policy.Standard().CheckFIPS())
	// Output: <nil>
}

func ExamplePolicy_NewSigningKey() {
	p := policy.Standard()
	key, err := p.NewSigningKey()
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(policy.KeyAlgorithm(key.Public()))
	// Output: MLDSA65-Ed25519-SHA512
}

func ExamplePolicy_NewDecryptionKey() {
	_, err := policy.CNSA2().NewDecryptionKey()
	fmt.Println(err)
	// Output: <nil>
}

func ExampleClassify() {
	fmt.Println(policy.Classify(policy.AlgorithmInfo{Name: "RSA", Bits: 3072}))
	// Output: quantum-vulnerable
}
