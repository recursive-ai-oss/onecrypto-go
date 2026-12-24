package inventory

import (
	"testing"

	"recursiveai.org/go/onecrypto/cms"
)

// A file named as content is what gets signed, or nothing is.
func TestReSignNamedContent(t *testing.T) {
	dir := t.TempDir()
	friend := issue(t, "friend", nil, false)
	message, err := cms.SignBytes([]byte("other"), []cms.Signer{signer(t, friend)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	q := Request{Verb: ReSign, Path: put(t, dir, "m.p7m", message), Target: "ml-dsa-44", AllowUnencryptedKey: true,
		VerifyCertificates: []string{put(t, dir, "friend.pem", friend.cert.PEM())}, Apply: true}
	for name, content := range map[string]string{"different": "alpha", "same": "other"} {
		q.Content = put(t, dir, name, []byte(content))
		refused(t, dir, q, UnsupportedInput)
		q.Force = "asked to"
		refused(t, dir, q, UnsupportedInput)
		q.Force = ""
	}
	q.Path = put(t, dir, "f.pdf", []byte("%PDF-1.7\n"))
	refused(t, dir, q, UnsupportedInput)
	for _, verb := range []Verb{Reissue, ReEncrypt, Rotate} {
		q.Verb = verb
		refused(t, dir, q, UnsupportedInput)
	}
	q.Verb, q.Path, q.Content, q.Out = ReSign, put(t, dir, "m2.p7m", message), "", dir+"/again.p7m"
	fix(t, q)
}
