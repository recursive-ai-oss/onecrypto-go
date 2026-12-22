package ades

// The validation report of ETSI TS 119 102-2.

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"

	"recursiveai.org/go/onecrypto/xmldsig"
)

const (
	nsReport      = "http://uri.etsi.org/19102/v1.4.1#"
	urnReport     = "urn:etsi:019102:"
	proofOwn      = urnReport + "poetype:validation"
	proofProvided = urnReport + "poetype:provided"
)

var mainIndications = map[Indication]string{Indeterminate: "indeterminate", TotalPassed: "total-passed", TotalFailed: "total-failed"}

// Report returns the outcome as an ETSI TS 119 102-2 XML validation report:
// for each signature its indication, the validation and best signature times,
// and the signer's certificate and path as validation objects. The report is
// not signed, so it proves nothing to anyone who did not make it.
func (r *XAdESResult) Report() ([]byte, error) {
	var all []*Outcome
	if r != nil {
		for _, s := range r.Signatures {
			all = append(all, &s.Outcome)
		}
	}
	return report(all)
}

func report(signatures []*Outcome) ([]byte, error) {
	if len(signatures) == 0 {
		return nil, ErrNoSignatures
	}
	w := &xmlWriter{}
	w.open("ValidationReport", "xmlns", nsReport, "xmlns:ds", xmldsig.Namespace)
	var objects [][]byte
	ids := map[[32]byte]string{}
	object := func(der []byte) string {
		sum := sha256.Sum256(der)
		if id, ok := ids[sum]; ok {
			return id
		}
		id := "certificate-" + hex.EncodeToString(sum[:])
		ids[sum] = id
		objects = append(objects, der)
		return id
	}
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
	for i, s := range signatures {
		w.open("SignatureValidationReport")
		w.open("SignatureIdentifier", "id", "signature-"+strconv.Itoa(i+1))
		if len(s.value) > 0 {
			w.binary("ds:SignatureValue", s.value)
		}
		w.leaf("HashOnly", "false")
		w.leaf("DocHashOnly", "false")
		if s.id != "" {
			w.leaf("DAIdentifier", s.id)
		}
		w.close("SignatureIdentifier")
		w.open("ValidationTimeInfo")
		w.leaf("ValidationTime", stamp(s.validationTime))
		w.open("BestSignatureTime")
		w.leaf("POETime", stamp(s.BestSignatureTime))
		kind := proofOwn
		if s.providedProof {
			kind = proofProvided
		}
		w.leaf("TypeOfProof", kind)
		w.close("BestSignatureTime")
		w.close("ValidationTimeInfo")
		if s.PKIXCertificate != nil {
			w.open("SignerInformation")
			w.open("SignerCertificate", "VOReference", object(s.PKIXCertificate.Raw))
			w.close("SignerCertificate")
			w.close("SignerInformation")
		}
		for _, chain := range s.Chains {
			for _, c := range chain {
				object(c.Raw)
			}
		}
		w.open("SignatureValidationStatus")
		w.leaf("MainIndication", urnReport+"mainindication:"+mainIndications[s.Indication])
		if s.SubIndication != "" {
			w.leaf("SubIndication", urnReport+"subindication:"+string(s.SubIndication))
		}
		w.close("SignatureValidationStatus")
		w.close("SignatureValidationReport")
	}
	if len(objects) > 0 {
		w.open("SignatureValidationObjects")
		for _, der := range objects {
			sum := sha256.Sum256(der)
			w.open("ValidationObject", "id", ids[sum])
			w.leaf("ObjectType", urnReport+"validationObject:certificate")
			w.open("ValidationObjectRepresentation")
			w.binary("base64", der)
			w.close("ValidationObjectRepresentation")
			w.close("ValidationObject")
		}
		w.close("SignatureValidationObjects")
	}
	w.close("ValidationReport")
	return w.b, nil
}
