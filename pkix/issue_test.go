package pkix_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"recursiveai.org/go/onecrypto"
	"recursiveai.org/go/onecrypto/pkix"
)

// What a request claims is not certified on its own word.
func TestIssueNamesOnlyWhatTheCallerVouchedFor(t *testing.T) {
	ca, err := pkix.NewCA("CA")
	if err != nil {
		t.Fatal(err)
	}
	request, _, err := pkix.NewRequest("a.test", "b.test")
	if err != nil {
		t.Fatal(err)
	}
	profile := pkix.TLSServerProfile()
	for _, names := range [][]string{nil, {"a.test"}, {"b.test"}} {
		c, err := ca.Issue(request, profile, names...)
		if c != nil || !errors.Is(err, onecrypto.ErrPolicy) {
			t.Fatal(names, c, err)
		}
		if len(names) == 1 && (strings.Contains(err.Error(), `"`+names[0]+`"`) || !strings.Contains(err.Error(), ".test")) {
			t.Fatal("the refusal does not list what was refused:", err)
		}
	}
	c, err := ca.Issue(request, profile, "B.TEST", "a.test")
	if err != nil {
		t.Fatal(err)
	}
	san, err := c.Extensions.SubjectAltNames()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, n := range san {
		got = append(got, n.Text)
	}
	if !slices.Equal(got, []string{"B.TEST", "a.test"}) || c.Subject.String() != "CN=a.test" {
		t.Fatal(got, c.Subject)
	}

	// A host name as common name is a name asked for; other subject fields are
	// left out.
	for subject, want := range map[string]string{
		"CN=evil.test":               "",
		"CN=Alice Example,O=Claimed": "CN=a.test",
		"CN=A.TEST,O=Claimed":        "CN=A.TEST",
	} {
		name, err := pkix.ParseNameString(subject)
		if err != nil {
			t.Fatal(err)
		}
		_, signer, err := pkix.NewRequest("x.test")
		if err != nil {
			t.Fatal(err)
		}
		r, err := pkix.CreateRequest(&pkix.RequestTemplate{Subject: name}, signer, nil)
		if err != nil {
			t.Fatal(err)
		}
		c, err := ca.Issue(r, profile, "a.test")
		switch {
		case want == "" && (c != nil || !errors.Is(err, onecrypto.ErrPolicy)):
			t.Fatal(subject, c, err)
		case want != "" && (err != nil || c.Subject.String() != want):
			t.Fatal(subject, err)
		}
	}

	// A profile that writes no names takes them as approval of the request.
	c, err = ca.Issue(request, pkix.CodeSigningProfile(), "a.test", "b.test")
	if err != nil {
		t.Fatal(err)
	}
	if san, _ := c.Extensions.SubjectAltNames(); len(san) != 0 {
		t.Fatal(san)
	}
}

func ExampleIdentity_Issue() {
	ca, err := pkix.NewCA("Example CA")
	if err != nil {
		panic(err)
	}
	request, _, err := pkix.NewRequest("www.example") // Comes from the requester.
	if err != nil {
		panic(err)
	}
	// The names are those the caller has checked.
	cert, err := ca.Issue(request, pkix.TLSServerProfile(), "www.example")
	if err != nil {
		panic(err)
	}
	fmt.Println(cert.Subject)
	// Output: CN=www.example
}

// A start left zero is now.
func TestZeroStart(t *testing.T) {
	_, key, err := pkix.NewRequest("a.test")
	if err != nil {
		t.Fatal(err)
	}
	name, err := pkix.ParseNameString("CN=root")
	if err != nil {
		t.Fatal(err)
	}
	root, err := pkix.CreateRoot(name, key, time.Time{}, 0, nil)
	if err != nil || time.Since(root.NotBefore) > time.Minute {
		t.Fatal(err)
	}
	a, err := pkix.NewAuthority(root, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	request, _, err := pkix.NewRequest("a.test")
	if err != nil {
		t.Fatal(err)
	}
	c, err := a.Issue(&pkix.IssueRequest{Request: request, Profile: pkix.TLSServerProfile()})
	if err != nil || time.Since(c.NotBefore) > time.Minute {
		t.Fatal(err)
	}
}
