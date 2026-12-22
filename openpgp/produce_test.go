package openpgp_test

import (
	"bytes"
	"errors"
	"testing"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/packet"
)

// The RFC 9580 appendix A.4 key, version 6.
func a4() openpgp.Keyring { return certificates("a4-v6-secret.asc") }

func signers() []openpgp.Signer { return []openpgp.Signer{{Certificate: a4()[0]}} }

const note = "first line\n- dashed line \nFrom here\n\nlast"

func TestSignRoundTrip(t *testing.T) {
	trust := &openpgp.VerifyOptions{Certificates: a4()}
	for _, text := range []bool{false, true} {
		o := &openpgp.SignOptions{Text: text, Armor: true}
		signed, err := openpgp.SignBytes([]byte(note), signers(), o)
		if err != nil {
			t.Fatal(err)
		}
		content, _, err := openpgp.VerifyBytes(signed, trust)
		if err != nil || string(bytes.ReplaceAll(content, []byte("\r\n"), []byte("\n"))) != note {
			t.Errorf("inline, text %v: %q %v", text, content, err)
		}
		var sig, clear, out bytes.Buffer
		if err := openpgp.SignDetached(&sig, bytes.NewReader([]byte(note)), signers(), o); err != nil {
			t.Fatal(err)
		}
		if _, err := openpgp.VerifyDetached(bytes.NewReader(sig.Bytes()), bytes.NewReader([]byte(note)), trust); err != nil {
			t.Errorf("detached, text %v: %v", text, err)
		}
		if _, err := openpgp.VerifyDetached(bytes.NewReader(sig.Bytes()), bytes.NewReader([]byte(note+"!")), trust); !errors.Is(err, onecrypto.ErrTampered) {
			t.Errorf("altered data: %v", err)
		}
		if err := openpgp.SignCleartext(&clear, bytes.NewReader([]byte(note)), signers(), o); err != nil {
			t.Fatal(err)
		}
		if _, err := openpgp.VerifyCleartext(&out, &clear, trust); err != nil || out.String() != "first line\n- dashed line\nFrom here\n\nlast" {
			t.Errorf("cleartext: %q %v", out.String(), err)
		}
	}
}

func TestEncryptRoundTrip(t *testing.T) {
	long := bytes.Repeat([]byte("0123456789abcdef"), 20000) // several parts and chunks
	for name, o := range map[string]openpgp.EncryptOptions{
		"auto":       {},
		"seipd1":     {Format: openpgp.FormatSEIPD1},
		"librepgp":   {Format: openpgp.FormatLibrePGP},
		"zip":        {Compression: packet.ZIP, Armor: true},
		"zlib":       {Compression: packet.ZLIB, Format: openpgp.FormatSEIPD1, Armor: true},
		"signed":     {Signers: signers()},
		"hidden":     {HideRecipients: true},
		"eax":        {AEAD: packet.EAX},
		"gcm-aes128": {AEAD: packet.GCM, Cipher: packet.AES128},
	} {
		for _, content := range [][]byte{nil, []byte("short"), long} {
			var session openpgp.SessionKey
			o.OnSessionKey = func(k openpgp.SessionKey) { session = k }
			msg, err := openpgp.EncryptBytes(content, a4(), &o)
			if err != nil {
				t.Fatal(name, err)
			}
			d := &openpgp.DecryptOptions{}
			if o.Signers != nil {
				d.Verify = &openpgp.VerifyOptions{Certificates: a4()}
			}
			plain, _, err := openpgp.DecryptBytes(msg, a4(), d)
			if err != nil || !bytes.Equal(plain, content) {
				t.Fatalf("%s, %d octets: %d octets, %v", name, len(content), len(plain), err)
			}
			plain, _, err = openpgp.DecryptBytes(msg, nil, &openpgp.DecryptOptions{SessionKey: &session})
			if err != nil || !bytes.Equal(plain, content) {
				t.Fatalf("%s: with the session key: %v", name, err)
			}
			if !o.Armor {
				msg[len(msg)-1] ^= 1
				if _, _, err := openpgp.DecryptBytes(msg, a4(), nil); !errors.Is(err, onecrypto.ErrTampered) {
					t.Errorf("%s: altered: %v", name, err)
				}
			}
		}
	}
}

func TestEncryptPassword(t *testing.T) {
	for _, format := range []openpgp.MessageFormat{openpgp.FormatAuto, openpgp.FormatSEIPD1, openpgp.FormatLibrePGP} {
		o := &openpgp.EncryptOptions{Passwords: [][]byte{[]byte("one"), []byte("two")}, Format: format}
		msg, err := openpgp.EncryptBytes([]byte("secret"), nil, o)
		if err != nil {
			t.Fatal(format, err)
		}
		plain, _, err := openpgp.DecryptBytes(msg, nil, &openpgp.DecryptOptions{Passwords: [][]byte{[]byte("two")}})
		if err != nil || string(plain) != "secret" {
			t.Errorf("format %d: %q %v", format, plain, err)
		}
	}
}

func TestWritingRefusals(t *testing.T) {
	for name, o := range map[string]*openpgp.EncryptOptions{
		"nobody":        {},
		"empty":         {Passwords: [][]byte{{}}},
		"3DES":          {Passwords: [][]byte{[]byte("p")}, Cipher: packet.TripleDES},
		"weak S2K":      {Passwords: [][]byte{[]byte("p")}, Format: openpgp.FormatSEIPD1, S2KCount: 1},
		"bzip2":         {Passwords: [][]byte{[]byte("p")}, Compression: packet.BZip2},
		"unknown AEAD":  {Passwords: [][]byte{[]byte("p")}, AEAD: 99},
		"public signer": {Passwords: [][]byte{[]byte("p")}, Signers: []openpgp.Signer{{Certificate: certificates("a3-v6-cert.asc")[0]}}},
	} {
		var out bytes.Buffer
		if err := openpgp.Encrypt(&out, bytes.NewReader(nil), nil, o); err == nil || out.Len() != 0 {
			t.Errorf("%s: %v, %d octets written", name, err, out.Len())
		}
	}
}

func TestPreparedSignature(t *testing.T) {
	p, err := openpgp.PrepareDetached(bytes.NewReader([]byte(note)), signers(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := p.Complete(&out, [][]byte{make([]byte, 64)}); err == nil || out.Len() != 0 {
		t.Errorf("a wrong signature was released: %v", err)
	}
}

func FuzzPreparedUnmarshal(f *testing.F) {
	p, err := openpgp.PrepareDetached(bytes.NewReader([]byte(note)), signers(), nil)
	if err != nil {
		f.Fatal(err)
	}
	state, err := p.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(state)
	f.Fuzz(func(t *testing.T, data []byte) {
		var p openpgp.Prepared
		if p.UnmarshalBinary(data) != nil {
			return
		}
		if _, err := p.MarshalBinary(); err != nil {
			t.Fatal(err)
		}
		p.ToBeSigned()
	})
}
