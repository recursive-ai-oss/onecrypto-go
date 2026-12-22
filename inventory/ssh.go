package inventory

import (
	"bytes"
	"encoding/pem"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/policy"
	"recursiveai.org/go/onecrypto/sshkey"
	"recursiveai.org/go/onecrypto/sshsig"
)

// sshUse describes an SSH public key.
func sshUse(k *sshkey.PublicKey, role policy.Role) AlgorithmUse {
	if u, ok := publicUse(k.Key()); ok {
		if u.Role == policy.RoleKey {
			u.Role = role
		}
		return u
	}
	name := k.Type
	switch {
	case strings.Contains(name, "ed25519"):
		name = "Ed25519"
	case strings.Contains(name, "ecdsa"):
		name = "ECDSA"
	case strings.Contains(name, "rsa"):
		name = "RSA"
	case strings.Contains(name, "dss"):
		name = "DSA"
	}
	return use(name, role, "", k.Bits(), "")
}

// sshKeyType finds where a key starts on a line of a key file: after the
// options, host names or principals that one of the three list formats puts
// before it.
func sshKeyType(line []byte) int {
	for at := 0; at < len(line); {
		rest := line[at:]
		for _, p := range []string{"ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"} {
			if bytes.HasPrefix(rest, []byte(p)) {
				// The key follows its type: "AAAA" begins every one.
				if _, after, ok := bytes.Cut(rest, []byte(" ")); ok && bytes.HasPrefix(after, []byte("AAAA")) {
					return at
				}
			}
		}
		i := bytes.IndexByte(rest, ' ')
		if i < 0 {
			break
		}
		at += i + 1
	}
	return -1
}

func sshAsset(k *sshkey.PublicKey) Asset {
	return Asset{Kind: PublicKey, Usage: SSH, Name: k.Comment, Algorithms: []AlgorithmUse{sshUse(k, sig)}}
}

// sshLines reads public keys, certificates, authorized_keys, known_hosts and
// allowed_signers, which all hold one key to a line.
func (s *scanner) sshLines(it *Item) bool {
	if !bytes.Contains(it.Data, []byte(" AAAA")) {
		if bytes.HasPrefix(it.Data, []byte("---- BEGIN SSH2 PUBLIC KEY ----")) {
			if k, err := sshkey.ParseRFC4716(it.Data); err == nil {
				it.Add(sshAsset(k))
				return true
			}
		}
		return false
	}
	found := false
	for line := range bytes.SplitSeq(it.Data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || len(line) > 64<<10 || line[0] == '#' {
			continue
		}
		at := sshKeyType(line)
		if at < 0 {
			continue
		}
		if !s.count(it.Location) {
			break
		}
		kind, _, _ := bytes.Cut(line[at:], []byte(" "))
		if bytes.Contains(kind, []byte("-cert-")) {
			c, err := sshkey.ParseAuthorizedCertificate(line[at:])
			if err != nil {
				s.problem(it.Location, err)
				continue
			}
			a := Asset{Kind: Certificate, Usage: SSH, Name: c.KeyID,
				Algorithms: []AlgorithmUse{sshUse(c.Key, sig), sshUse(c.SignatureKey, sig)}}
			if c.ValidBefore < 1<<40 {
				a.NotAfter = time.Unix(int64(c.ValidBefore), 0).UTC()
			}
			it.Add(a)
			found = true
			continue
		}
		k, err := sshkey.ParseAuthorizedKey(line[at:])
		if err != nil {
			s.problem(it.Location, err)
			continue
		}
		it.Add(sshAsset(k))
		found = true
	}
	return found
}

// sshPrivateKey reads an OpenSSH private key file, whose public half is in
// the clear even when the key is encrypted (PROTOCOL.key).
func (s *scanner) sshPrivateKey(it *Item, text []byte) error {
	h, err := sshkey.Inspect(text)
	if err != nil {
		return err
	}
	a := Asset{Kind: PrivateKey, Usage: SSH, Algorithms: []AlgorithmUse{sshUse(h.PublicKey, sig)}}
	if h.Cipher != "none" {
		a.Algorithms = append(a.Algorithms, use(h.Cipher, cip, "", 0, ""))
	}
	it.Add(a)
	return nil
}

func (s *scanner) sshSignature(it *Item, data []byte) {
	if b, _ := pem.Decode(data); b != nil {
		data = b.Bytes
	}
	g, err := sshsig.Parse(data)
	if err != nil {
		s.problem(it.Location, err)
		return
	}
	a := Asset{Kind: Signature, Name: g.Namespace, Algorithms: []AlgorithmUse{sshUse(g.PublicKey, sig)}}
	a.Algorithms = append(a.Algorithms, use(map[string]string{"sha256": "SHA-256", "sha512": "SHA-512"}[g.HashAlgorithm], hsh, "", 0, ""))
	it.Add(a)
}
