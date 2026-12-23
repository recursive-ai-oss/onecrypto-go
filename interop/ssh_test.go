package interop

// The building blocks of an SSH transport against OpenSSH: a key exchange
// (sntrup761 with X25519, and finite-field Diffie-Hellman), then protected
// packets in both directions. The packet layout lives here; the library has
// none of it.

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/pem"
	"hash"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"recursiveai.org/go/onecrypto/chacha20"
	"recursiveai.org/go/onecrypto/ffdh"
	"recursiveai.org/go/onecrypto/poly1305"
	"recursiveai.org/go/onecrypto/sntrup761"
	"recursiveai.org/go/onecrypto/umac"
)

func sshString(parts ...[]byte) (out []byte) {
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

func sshMPInt(b []byte) []byte {
	b = bytes.TrimLeft(b, "\x00")
	if len(b) > 0 && b[0] >= 0x80 {
		b = append([]byte{0}, b...)
	}
	return sshString(b)
}

func sshTake(t *testing.T, b *[]byte) []byte {
	t.Helper()
	if len(*b) < 4 || len(*b)-4 < int(binary.BigEndian.Uint32(*b)) {
		t.Fatal("short SSH string")
	}
	n := 4 + int(binary.BigEndian.Uint32(*b))
	s := (*b)[4:n]
	*b = (*b)[n:]
	return s
}

type sshPlain struct {
	t *testing.T
	r *bufio.Reader
	w io.Writer
}

func (c sshPlain) read(n int) []byte {
	c.t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(c.r, b); err != nil {
		c.t.Fatal(err)
	}
	return b
}

func (c sshPlain) version() []byte {
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatal(err)
		}
		if strings.HasPrefix(line, "SSH-") {
			return []byte(strings.TrimRight(line, "\r\n"))
		}
	}
}

// packet frames a payload: the part after the length is padded to a multiple of
// block, counting the length itself unless it is protected apart.
func packet(payload []byte, block int, apart bool) []byte {
	n := 1 + len(payload)
	if !apart {
		n += 4
	}
	pad := block - n%block
	if pad < 4 {
		pad += block
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	out = append(append(out, byte(pad)), payload...)
	return append(out, make([]byte, pad)...)
}

func (c sshPlain) send(payload []byte) {
	if _, err := c.w.Write(packet(payload, 8, false)); err != nil {
		c.t.Fatal(err)
	}
}

func (c sshPlain) recv(kind byte) []byte {
	c.t.Helper()
	n := binary.BigEndian.Uint32(c.read(4))
	if n < 6 || n > 1<<18 {
		c.t.Fatalf("packet of %d bytes", n)
	}
	b := c.read(int(n))
	p := b[1 : len(b)-int(b[0])]
	if p[0] != kind {
		c.t.Fatalf("message %d, want %d: %q", p[0], kind, p)
	}
	return p[1:]
}

func kexInit(kex, cipherName, mac string) []byte {
	b := append([]byte{20}, make([]byte, 16)...)
	rand.Read(b[1:])
	for _, list := range []string{kex, "ssh-ed25519", cipherName, cipherName, mac, mac, "none", "none", "", ""} {
		b = append(b, sshString([]byte(list))...)
	}
	return append(b, 0, 0, 0, 0, 0)
}

// protection is one direction of a transport.
type protection struct {
	name   string
	seq    uint32
	key    []byte
	stream cipher.Stream
	mac    *umac.MAC
}

func newProtection(t *testing.T, cipherName, macName string, derive func(byte, int) []byte, letters [3]byte, seq uint32) *protection {
	p := &protection{name: cipherName, seq: seq}
	if cipherName == "chacha20-poly1305@openssh.com" {
		p.key = derive(letters[1], 64)
		return p
	}
	block, err := aes.NewCipher(derive(letters[1], 16))
	if err != nil {
		t.Fatal(err)
	}
	p.stream = cipher.NewCTR(block, derive(letters[0], 16))
	tag := 16
	if strings.HasPrefix(macName, "umac-64") {
		tag = 8
	}
	if p.mac, err = umac.New(derive(letters[2], 16), tag); err != nil {
		t.Fatal(err)
	}
	return p
}

// chacha returns the cipher of one of the two keys at block 0 for this packet,
// and the one-time Poly1305 key from the main key.
func (p *protection) chacha(t *testing.T) (main, length *chacha20.Cipher, oneTime []byte) {
	nonce := binary.BigEndian.AppendUint64(nil, uint64(p.seq))
	main, err := chacha20.NewCipher(p.key[:32], nonce)
	if err != nil {
		t.Fatal(err)
	}
	length, err = chacha20.NewCipher(p.key[32:], nonce)
	if err != nil {
		t.Fatal(err)
	}
	oneTime = make([]byte, 32)
	main.XORKeyStream(oneTime, oneTime)
	main.SetCounter(1)
	return main, length, oneTime
}

func (p *protection) seal(t *testing.T, payload []byte) []byte {
	defer func() { p.seq++ }()
	nonce := binary.BigEndian.AppendUint64(nil, uint64(p.seq))
	if p.key != nil {
		out := packet(payload, 8, true)
		main, length, oneTime := p.chacha(t)
		length.XORKeyStream(out[:4], out[:4])
		main.XORKeyStream(out[4:], out[4:])
		m, err := poly1305.New(oneTime)
		if err != nil {
			t.Fatal(err)
		}
		m.Write(out)
		return m.Sum(out)
	}
	out := packet(payload, 16, true)
	p.stream.XORKeyStream(out[4:], out[4:])
	p.mac.Write(out)
	return p.mac.Sum(out, nonce)
}

func (p *protection) open(t *testing.T, c sshPlain) []byte {
	t.Helper()
	defer func() { p.seq++ }()
	head := c.read(4)
	plainHead := bytes.Clone(head)
	if p.key != nil {
		_, length, _ := p.chacha(t)
		length.XORKeyStream(plainHead, plainHead)
	}
	n := binary.BigEndian.Uint32(plainHead)
	if n < 8 || n > 1<<18 {
		t.Fatalf("%s: packet of %d bytes", p.name, n)
	}
	body := c.read(int(n))
	wire := append(bytes.Clone(head), body...)
	if p.key != nil {
		main, _, oneTime := p.chacha(t)
		m, err := poly1305.New(oneTime)
		if err != nil {
			t.Fatal(err)
		}
		m.Write(wire)
		if !m.Verify(c.read(16)) {
			t.Fatalf("%s: tag refused", p.name)
		}
		main.XORKeyStream(body, body)
	} else {
		p.mac.Write(wire)
		if !p.mac.Verify(binary.BigEndian.AppendUint64(nil, uint64(p.seq)), c.read(p.mac.TagSize())) {
			t.Fatalf("%s: tag refused", p.name)
		}
		p.stream.XORKeyStream(body, body)
	}
	return body[1 : len(body)-int(body[0])]
}

// deriver is the key derivation of RFC 4253 7.2; secret is K as it is hashed.
func deriver(newHash func() hash.Hash, secret, h []byte) func(byte, int) []byte {
	sum := func(parts ...[]byte) []byte {
		d := newHash()
		for _, p := range parts {
			d.Write(p)
		}
		return d.Sum(nil)
	}
	return func(letter byte, n int) []byte {
		out := sum(secret, h, []byte{letter}, h)
		for len(out) < n {
			out = append(out, sum(secret, h, out)...)
		}
		return out[:n]
	}
}

func hostKey(t *testing.T, dir string) (string, ed25519.PrivateKey) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "host")
	if err := os.WriteFile(name, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return name, key
}

// Our side as the client of `sshd -i`: we generate the sntrup761 key and
// decapsulate, or agree in a MODP group, check the server's signature over the
// exchange, and exchange protected packets.
func TestSSHClient(t *testing.T) {
	sshd := os.Getenv("SSHD")
	if sshd == "" {
		sshd = "/usr/sbin/sshd"
	}
	if _, err := os.Stat(sshd); err != nil {
		t.Skip("no sshd")
	}
	dir := t.TempDir()
	hostFile, host := hostKey(t, dir)
	config := filepath.Join(dir, "sshd_config")
	text := "HostKey " + hostFile + "\nPidFile " + dir + "/pid\nUsePAM no\nStrictModes no\n" +
		"KexAlgorithms sntrup761x25519-sha512,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512\n" +
		"Ciphers aes128-ctr,chacha20-poly1305@openssh.com\nMACs umac-64-etm@openssh.com,umac-128-etm@openssh.com\n"
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		kex, cipher, mac string
		group            *ffdh.Group
	}{
		{"sntrup761x25519-sha512", "chacha20-poly1305@openssh.com", "umac-64-etm@openssh.com", nil},
		{"sntrup761x25519-sha512", "aes128-ctr", "umac-64-etm@openssh.com", nil},
		{"sntrup761x25519-sha512", "aes128-ctr", "umac-128-etm@openssh.com", nil},
		{"diffie-hellman-group14-sha256", "aes128-ctr", "umac-128-etm@openssh.com", ffdh.MODP2048()},
		{"diffie-hellman-group16-sha512", "chacha20-poly1305@openssh.com", "umac-64-etm@openssh.com", ffdh.MODP4096()},
		{"diffie-hellman-group18-sha512", "aes128-ctr", "umac-64-etm@openssh.com", ffdh.MODP8192()},
	} {
		t.Run(c.kex+"/"+c.cipher+"/"+c.mac, func(t *testing.T) {
			args := []string{"-i", "-f", config, "-E", filepath.Join(dir, "log")}
			if os.Getenv("SSHD") != "" {
				lib := filepath.Join(filepath.Dir(filepath.Dir(sshd)), "lib", "openssh")
				args = append(args, "-oSshdSessionPath="+lib+"/sshd-session", "-oSshdAuthPath="+lib+"/sshd-auth")
			}
			cmd := exec.Command(sshd, args...)
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			timer := time.AfterFunc(time.Minute, func() { cmd.Process.Kill() })
			defer func() {
				timer.Stop()
				cmd.Process.Kill()
				cmd.Wait()
				if t.Failed() {
					log, _ := os.ReadFile(filepath.Join(dir, "log"))
					t.Logf("sshd: %s", log)
				}
			}()
			conn := sshPlain{t, bufio.NewReader(out), in}
			mine := []byte("SSH-2.0-interop")
			in.Write(append(bytes.Clone(mine), '\r', '\n'))
			theirs := conn.version()
			init := kexInit(c.kex+",ext-info-c", c.cipher, c.mac)
			conn.send(init)
			serverInit := append([]byte{20}, conn.recv(20)...)

			var public []byte
			var dk *sntrup761.DecapsulationKey
			var x *ecdh.PrivateKey
			var dh *ffdh.PrivateKey
			newHash := sha512.New
			if c.group == nil {
				if dk, err = sntrup761.GenerateKey(); err != nil {
					t.Fatal(err)
				}
				if x, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
					t.Fatal(err)
				}
				public = sshString(append(dk.EncapsulationKey().Bytes(), x.PublicKey().Bytes()...))
			} else {
				if dh, err = c.group.GenerateKeyOfLength(1024); err != nil {
					t.Fatal(err)
				}
				public = sshMPInt(dh.PublicKey().Bytes())
				if strings.HasSuffix(c.kex, "sha256") {
					newHash = sha256.New
				}
			}
			conn.send(append([]byte{30}, public...))
			reply := conn.recv(31)
			hostBlob := sshTake(t, &reply)
			serverPublic := sshTake(t, &reply)
			signature := sshTake(t, &reply)
			sshTake(t, &signature) // the algorithm name

			var secret, serverValue []byte
			if c.group == nil {
				if len(serverPublic) != sntrup761.CiphertextSize+32 {
					t.Fatalf("reply of %d bytes", len(serverPublic))
				}
				kem, err := dk.Decapsulate(serverPublic[:sntrup761.CiphertextSize])
				if err != nil {
					t.Fatal(err)
				}
				peer, err := ecdh.X25519().NewPublicKey(serverPublic[sntrup761.CiphertextSize:])
				if err != nil {
					t.Fatal(err)
				}
				classic, err := x.ECDH(peer)
				if err != nil {
					t.Fatal(err)
				}
				k := sha512.Sum512(append(kem, classic...))
				secret, serverValue = sshString(k[:]), sshString(serverPublic)
			} else {
				shared, err := dh.SharedSecret(serverPublic)
				if err != nil {
					t.Fatal(err)
				}
				secret, serverValue = sshMPInt(shared), sshString(serverPublic)
			}
			d := newHash()
			d.Write(sshString(mine, theirs, init, serverInit, hostBlob))
			d.Write(public)
			d.Write(serverValue)
			d.Write(secret)
			h := d.Sum(nil)
			if !ed25519.Verify(host.Public().(ed25519.PublicKey), h, sshTake(t, &signature)) {
				t.Fatal("the server signed another exchange: the shared secrets differ")
			}
			conn.recv(21)
			conn.send([]byte{21})
			derive := deriver(newHash, secret, h)
			send := newProtection(t, c.cipher, c.mac, derive, [3]byte{'A', 'C', 'E'}, 3)
			receive := newProtection(t, c.cipher, c.mac, derive, [3]byte{'B', 'D', 'F'}, 3)
			if p := receive.open(t, conn); p[0] != 7 {
				t.Fatalf("message %d, want EXT_INFO", p[0])
			}
			if _, err := in.Write(send.seal(t, append([]byte{5}, sshString([]byte("ssh-userauth"))...))); err != nil {
				t.Fatal(err)
			}
			if p := receive.open(t, conn); p[0] != 6 {
				t.Fatalf("message %d, want SERVICE_ACCEPT: %q", p[0], p)
			}
		})
	}
}

// Our side as a server to `ssh`: we encapsulate to the client's sntrup761 key
// and sign the exchange. The client sends NEWKEYS only if the signature covers
// the hash it computed itself, which needs its shared secret to equal ours.
func TestSSHServerEncapsulation(t *testing.T) {
	client, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh")
	}
	dir := t.TempDir()
	_, host := hostKey(t, dir)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback:", err)
	}
	defer listener.Close()
	for range 3 {
		_, port, _ := net.SplitHostPort(listener.Addr().String())
		cmd := exec.Command(client, "-F", "/dev/null", "-p", port, "-oKexAlgorithms=sntrup761x25519-sha512",
			"-oStrictHostKeyChecking=no", "-oUserKnownHostsFile=/dev/null", "-oBatchMode=yes",
			"-oIdentityFile=/dev/null", "-oIdentityAgent=none", "interop@127.0.0.1", "true")
		cmd.Env = []string{"HOME=" + dir}
		var log bytes.Buffer
		cmd.Stderr = &log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		timer := time.AfterFunc(time.Minute, func() { cmd.Process.Kill(); listener.Close() })
		func() {
			defer func() {
				timer.Stop()
				cmd.Process.Kill()
				cmd.Wait()
				if t.Failed() {
					t.Logf("ssh: %s", log.Bytes())
				}
			}()
			accepted, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer accepted.Close()
			accepted.SetDeadline(time.Now().Add(time.Minute))
			conn := sshPlain{t, bufio.NewReader(accepted), accepted}
			mine := []byte("SSH-2.0-interop")
			accepted.Write(append(bytes.Clone(mine), '\r', '\n'))
			theirs := conn.version()
			init := kexInit("sntrup761x25519-sha512", "aes128-ctr", "umac-64-etm@openssh.com")
			conn.send(init)
			clientInit := append([]byte{20}, conn.recv(20)...)
			request := conn.recv(30)
			public := sshTake(t, &request)
			if len(public) != sntrup761.EncapsulationKeySize+32 {
				t.Fatalf("client value of %d bytes", len(public))
			}
			ek, err := sntrup761.NewEncapsulationKey(public[:sntrup761.EncapsulationKeySize])
			if err != nil {
				t.Fatal(err)
			}
			kem, ciphertext := ek.Encapsulate()
			x, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			peer, err := ecdh.X25519().NewPublicKey(public[sntrup761.EncapsulationKeySize:])
			if err != nil {
				t.Fatal(err)
			}
			classic, err := x.ECDH(peer)
			if err != nil {
				t.Fatal(err)
			}
			k := sha512.Sum512(append(kem, classic...))
			value := append(ciphertext, x.PublicKey().Bytes()...)
			blob := sshString([]byte("ssh-ed25519"), host.Public().(ed25519.PublicKey))
			h := sha512.Sum512(append(sshString(theirs, mine, clientInit, init, blob, public, value), sshString(k[:])...))
			signature := sshString([]byte("ssh-ed25519"), ed25519.Sign(host, h[:]))
			conn.send(append([]byte{31}, sshString(blob, value, signature)...))
			conn.send([]byte{21})
			conn.recv(21)
		}()
		if t.Failed() {
			return
		}
	}
}
