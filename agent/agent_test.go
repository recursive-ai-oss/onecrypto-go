package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"recursiveai.org/go/onecrypto/internal/errs"
	"recursiveai.org/go/onecrypto/sshkey"
)

// The tests reach only the stand-ins below: every client is given a Dial, so
// no agent of the person running them is ever contacted.
func serve(handle func(net.Conn)) Dialer {
	return func(context.Context) (net.Conn, error) {
		ours, theirs := net.Pipe()
		go func() {
			defer theirs.Close()
			handle(theirs)
		}()
		return ours, nil
	}
}

// sshReplies answers each request with the next of replies, sent as it is.
func sshReplies(replies ...[]byte) Dialer {
	i := 0
	return serve(func(c net.Conn) {
		var head [4]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			return
		}
		io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint32(head[:])))
		if i < len(replies) {
			i++
			c.Write(replies[i-1])
		}
	})
}

func packet(kind byte, body []byte) []byte {
	return sshkey.AppendString(nil, append([]byte{kind}, body...))
}

var testKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))

func identities(t testing.TB) []byte {
	pub, err := sshkey.NewPublicKey(testKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	body := binary.BigEndian.AppendUint32(nil, 1)
	return packet(sshIdentitiesAnswer, sshkey.AppendString(sshkey.AppendString(body, pub.Blob), "test"))
}

func signature(value []byte) []byte {
	return packet(sshSignResponse, sshkey.AppendString(nil, sshkey.AppendString(sshkey.AppendString(nil, "ssh-ed25519"), value)))
}

func TestSSH(t *testing.T) {
	message := []byte("message")
	good := ed25519.Sign(testKey, message)
	flipped := bytes.Clone(good)
	flipped[0] ^= 1
	for _, test := range []struct {
		name  string
		reply []byte
		want  error
	}{
		{"good", signature(good), nil},
		{"flipped", signature(flipped), errs.ErrTampered},
		{"refused", packet(sshFailure, nil), errs.ErrWrongKey},
		{"truncated", signature(good)[:20], errs.ErrFormat},
		{"trailing", packet(sshSignResponse, append(signature(good)[5:], 0)), errs.ErrFormat},
		{"other type", packet(99, nil), errs.ErrFormat},
		{"too long", []byte{0xff, 0xff, 0xff, 0xff}, errs.ErrLimit},
		{"empty", []byte{0, 0, 0, 0}, errs.ErrFormat},
	} {
		client := NewSSH(SSHOptions{Dial: sshReplies(identities(t), test.reply)})
		key, err := client.Key(context.Background(), testKey.Public())
		if err != nil {
			t.Fatal(test.name, err)
		}
		sig, err := key.Sign(nil, message, crypto.Hash(0))
		if !errors.Is(err, test.want) || (err == nil) != (sig != nil) {
			t.Errorf("%s: %v", test.name, err)
		}
	}
	if _, err := NewSSH(SSHOptions{}).Identities(context.Background()); err == nil {
		t.Error("no socket was accepted")
	}
}

func TestCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	client := NewSSH(SSHOptions{Dial: serve(func(c net.Conn) {
		io.ReadFull(c, make([]byte, 5))
		cancel()
		io.ReadAll(c)
	})})
	if _, err := client.Identities(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// gpgScript greets and then answers each command line with what reply gives.
func gpgScript(reply func(command string) string) Dialer {
	return serve(func(c net.Conn) {
		io.WriteString(c, "OK\n")
		lines := bufio.NewScanner(c)
		for lines.Scan() {
			if _, err := io.WriteString(c, reply(lines.Text())); err != nil {
				return
			}
		}
	})
}

func TestGPGHostile(t *testing.T) {
	const grip = "0123456789ABCDEF0123456789ABCDEF01234567"
	for _, test := range []struct {
		reply string
		want  error
	}{
		{"ERR 67108881 No secret key\n", errs.ErrWrongKey},
		{"ERR 83886179 Cancelled\n", errs.ErrPassphrase},
		{"D (10:public-key(3:rsa(1:n4294967295:x\nOK\n", errs.ErrFormat},
		{"D " + string(bytes.Repeat([]byte("("), 900)) + "\nOK\n", errs.ErrFormat},
		{"D " + string(bytes.Repeat([]byte("a"), 2000)) + "\nOK\n", errs.ErrFormat},
		{"D %\nOK\n", errs.ErrFormat},
		{string(bytes.Repeat([]byte("# filler\n"), 200)), errs.ErrLimit},
		{"HTTP/1.1 200\n", errs.ErrFormat},
	} {
		client := NewGPG(GPGOptions{MaxReplyBytes: 1500, NoForwardEnvironment: true,
			Dial: gpgScript(func(string) string { return test.reply })})
		if _, err := client.Key(context.Background(), grip); !errors.Is(err, test.want) {
			t.Errorf("%.20q: %v", test.reply, err)
		}
	}
}

func TestUnpadPKCS1(t *testing.T) {
	standIn := bytes.Repeat([]byte{9}, 16)
	key := bytes.Repeat([]byte{5}, 16)
	em := append(append([]byte{0, 2}, bytes.Repeat([]byte{1}, 45)...), 0)
	em = append(em, key...)
	if got, err := unpadPKCS1(em, standIn); err != nil || !bytes.Equal(got, key) {
		t.Fatal(got, err)
	}
	for _, at := range []int{0, 1, 5, 9, 47} {
		bad := bytes.Clone(em)
		bad[at] ^= 2
		if at == 5 || at == 9 {
			bad[at] = 0
		}
		if got, err := unpadPKCS1(bad, standIn); err != nil || !bytes.Equal(got, standIn) {
			t.Errorf("octet %d: %x %v", at, got, err)
		}
		if at < 2 {
			if _, err := unpadPKCS1(bad, nil); err != rsa.ErrDecryption {
				t.Errorf("octet %d: %v", at, err)
			}
		}
	}
}

func TestUnpadOAEP(t *testing.T) {
	// EME-OAEP encoding of RFC 8017 7.1.1, checked against the decoder.
	message, seed := []byte("secret"), bytes.Repeat([]byte{3}, 32)
	label := sha256.Sum256(nil)
	db := make([]byte, 128-33)
	copy(db, label[:])
	db[len(db)-len(message)-1] = 1
	copy(db[len(db)-len(message):], message)
	masked := bytes.Clone(seed)
	mgf1XOR(db, seed, crypto.SHA256)
	mgf1XOR(masked, db, crypto.SHA256)
	em := append(append([]byte{0}, masked...), db...)
	opts := &rsa.OAEPOptions{Hash: crypto.SHA256}
	if got, err := unpadOAEP(bytes.Clone(em), opts); err != nil || !bytes.Equal(got, message) {
		t.Fatal(got, err)
	}
	for i := range em {
		bad := bytes.Clone(em)
		bad[i] ^= 1
		if _, err := unpadOAEP(bad, opts); err != rsa.ErrDecryption {
			t.Fatalf("octet %d: %v", i, err)
		}
	}
}

func FuzzSexp(f *testing.F) {
	f.Add([]byte("(10:public-key(3:rsa(1:n1:a)(1:e1:b)))"))
	f.Add([]byte("(5:value3:abc)"))
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := parseSexp(data)
		if err != nil {
			return
		}
		var write func([]byte, *sexp) []byte
		write = func(out []byte, s *sexp) []byte {
			if s.list == nil {
				return atom(out, s.atom)
			}
			out = append(out, '(')
			for _, c := range s.list {
				out = write(out, c)
			}
			return append(out, ')')
		}
		if _, err := parseSexp(write(nil, s)); err != nil {
			t.Fatal("does not read its own form")
		}
	})
}

func FuzzAssuan(f *testing.F) {
	f.Add("S KEYINFO 0123456789ABCDEF0123456789ABCDEF01234567 D - - - P\nOK\n")
	f.Add("D a%25b\nINQUIRE X\nERR 1 x\n")
	f.Fuzz(func(t *testing.T, reply string) {
		client := NewGPG(GPGOptions{NoForwardEnvironment: true, Dial: serve(func(c net.Conn) {
			go io.Copy(io.Discard, c)
			io.WriteString(c, "OK\n"+reply)
		})})
		client.Keys(context.Background())
	})
}

func FuzzSSHReply(f *testing.F) {
	f.Add(identities(f))
	f.Fuzz(func(t *testing.T, reply []byte) {
		NewSSH(SSHOptions{Dial: sshReplies(reply)}).Identities(context.Background())
	})
}

// Only a failure from before the ciphertext is sent says that the key was not
// asked: the refusal of the operation does not, whatever its code.
func TestGPGUnreached(t *testing.T) {
	unreached := func(context.Context) (net.Conn, error) { return nil, errors.New("nothing listens") }
	before := func(line string) string {
		if strings.HasPrefix(line, "SETKEY ") {
			return "ERR 67108881 No secret key\n"
		}
		return "OK\n"
	}
	during := func(line string) string {
		if strings.HasPrefix(line, "PKDECRYPT") {
			return "ERR 67108881 No secret key\n"
		}
		return "OK\n"
	}
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for i, c := range []struct {
		ctx       context.Context
		dial      Dialer
		unreached bool
	}{
		{context.Background(), unreached, true},
		{ended, gpgScript(during), true},
		{context.Background(), gpgScript(before), true},
		{context.Background(), gpgScript(during), false},
	} {
		client := NewGPG(GPGOptions{NoForwardEnvironment: true, Dial: c.dial})
		key := &GPGXKey{gpgKey{gpg: client, ctx: c.ctx, grip: strings.Repeat("A", 40), public: peer.PublicKey()}}
		_, err := key.SharedSecret(peer.PublicKey().Bytes())
		if err == nil || errors.Is(err, errs.ErrKeyUnavailable) != c.unreached {
			t.Error(i, err)
		}
		var e *Error
		if c.ctx == ended && !errors.Is(err, context.Canceled) || c.ctx != ended && !errors.As(err, &e) {
			t.Error(i, "the cause is lost:", err)
		}
	}
}
