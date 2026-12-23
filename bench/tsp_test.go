package bench

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/timestamp"

	"recursiveai.org/go/onecrypto/tsp"
)

var tsaPolicy = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}

// tsaID is a time-stamping certificate: its one extended key usage must be
// critical (RFC 3161 2.3), which x509 does only when the extension is given.
var tsaID = sync.OnceValue(func() identity {
	key := ecKey()
	timeStamping := must(asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}}))
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(2),
		Subject:         pkix.Name{CommonName: "Time-stamping authority"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: timeStamping}},
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key))
	return identity{key, must(x509.ParseCertificate(der))}
})

type tsaLib struct {
	name    string
	respond func(request []byte) ([]byte, error)
	verify  func(response []byte) error
}

// Each respond reads the request and signs a response with the certificate in
// it. Each verify reads the response and checks the token's signature, without
// deciding whether the authority is trusted. Ours also matches the response to
// its request.
func tsaLibs(request *tsp.Request) []tsaLib {
	id := tsaID()
	authority := &tsp.Authority{Certificate: id.cert, Key: id.key, TSAPolicy: tsaPolicy, Serial: tsp.Counter(1)}
	serial := big.NewInt(1 << 40)
	return []tsaLib{
		{
			ours,
			func(r []byte) ([]byte, error) { return authority.Respond(r, time.Now()) },
			func(resp []byte) error {
				report, err := tsp.Verify(resp, request, &tsp.VerifyOptions{SignatureOnly: true})
				if err != nil {
					return err
				}
				return report.Err()
			},
		},
		{
			"digitorus",
			func(r []byte) ([]byte, error) {
				q, err := timestamp.ParseRequest(r)
				if err != nil {
					return nil, err
				}
				serial.Add(serial, big.NewInt(1))
				stamp := timestamp.Timestamp{
					HashAlgorithm: q.HashAlgorithm, HashedMessage: q.HashedMessage, Nonce: q.Nonce,
					Policy: tsaPolicy, SerialNumber: serial, Time: time.Now().UTC().Truncate(time.Second), AddTSACertificate: q.Certificates,
				}
				return stamp.CreateResponseWithOpts(id.cert, id.key, crypto.SHA256)
			},
			func(resp []byte) error {
				_, err := timestamp.ParseResponse(resp)
				return err
			},
		},
	}
}

func tspRequest() *tsp.Request {
	digest := sha256.Sum256(data(1024))
	return must(tsp.NewRequest(crypto.SHA256, digest[:], nil))
}

func TestTimestamps(t *testing.T) {
	request := tspRequest()
	libs := tsaLibs(request)
	for _, w := range libs {
		response, err := w.respond(request.Raw)
		ok(t, w.name+" respond", err)
		for _, r := range libs {
			ok(t, r.name+" verifies "+w.name, r.verify(response))
		}
	}
}

func BenchmarkTimestamps(b *testing.B) {
	request := tspRequest()
	libs := tsaLibs(request)
	response := must(libs[0].respond(request.Raw))
	var respond, verify []side
	for _, l := range libs {
		respond = append(respond, side{l.name, func() error { _, err := l.respond(request.Raw); return err }})
		verify = append(verify, side{l.name, func() error { return l.verify(response) }})
	}
	versus(b, "respond", 0, respond...)
	versus(b, "verify", 0, verify...)
}
