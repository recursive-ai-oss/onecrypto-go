package gnupg_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto/openpgp"
	"recursiveai.org/go/onecrypto/openpgp/gnupg"
)

func TestStoresWriteNoSecretKey(t *testing.T) {
	c, err := openpgp.Generate(&openpgp.GenerateOptions{UserIDs: []string{"a@example.org"}, Version: 4})
	if err != nil {
		t.Fatal(err)
	}
	box := gnupg.NewKeybox(time.Now())
	if err := box.Add(c); err != nil {
		t.Fatal(err)
	}
	var boxed bytes.Buffer
	if _, err := box.WriteTo(&boxed); err != nil {
		t.Fatal(err)
	}
	dir := gnupg.NewCertDir(t.TempDir(), gnupg.Limits{})
	name, err := dir.Insert(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := dir.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	// The trust root keeps its secret key.
	if err := dir.InsertTrustRoot(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	root, err := dir.Get(gnupg.TrustRootName)
	if err != nil {
		t.Fatal(err)
	}
	var secring bytes.Buffer
	if _, err := c.WriteSecretTo(&secring); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(root.Data, c.Primary.Secret.Data) {
		t.Error("the trust root lost its secret key")
	}
	keyring, err := gnupg.ParseKeyring(secring.Bytes(), gnupg.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	var public, whole bytes.Buffer
	if _, err := keyring.WriteTo(&public); err != nil {
		t.Fatal(err)
	}
	if _, err := keyring.WriteSecretTo(&whole); err != nil || !bytes.Equal(whole.Bytes(), secring.Bytes()) {
		t.Errorf("WriteSecretTo: %v", err)
	}
	for _, k := range c.Keys() {
		for what, data := range map[string][]byte{"keybox": boxed.Bytes(), "directory": stored.Data, "keyring": public.Bytes()} {
			if bytes.Contains(data, k.Secret.Data) {
				t.Errorf("%s: holds secret key data", what)
			}
		}
	}
}
