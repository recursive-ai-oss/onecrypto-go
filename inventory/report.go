package inventory

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"recursiveai.org/go/onecrypto/policy"
)

type object = map[string]any

func date(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func writeJSON(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

// WriteJSON writes the report as a JSON object with the members time,
// assets, findings and issues.
func (r *Report) WriteJSON(w io.Writer) error {
	assets, findings, issues := []object{}, []object{}, []object{}
	for _, a := range r.Assets {
		algorithms := []object{}
		for _, u := range a.Algorithms {
			o := object{"name": u.Name, "class": u.Class.String()}
			for k, v := range map[string]string{"oid": u.OID, "curve": u.Curve} {
				if v != "" {
					o[k] = v
				}
			}
			if u.Bits != 0 {
				o["bits"] = u.Bits
			}
			algorithms = append(algorithms, o)
		}
		o := object{"id": a.ID, "kind": a.Kind, "location": a.Location, "usage": a.Usage, "algorithms": algorithms}
		if a.Name != "" {
			o["name"] = a.Name
		}
		if !a.NotAfter.IsZero() {
			o["not_after"] = date(a.NotAfter)
		}
		if len(a.DependsOn) > 0 {
			o["depends_on"] = a.DependsOn
		}
		assets = append(assets, o)
	}
	for _, f := range r.Findings {
		o := object{"asset": f.Asset, "location": f.Location, "severity": f.Severity.String(), "reason": f.Reason,
			"verb": f.Verb, "deadline": f.Deadline}
		if f.Command != "" {
			o["command"] = f.Command
		}
		findings = append(findings, o)
	}
	for _, i := range r.Issues {
		issues = append(issues, object{"location": i.Location, "kind": i.Kind, "detail": i.Detail})
	}
	return writeJSON(w, object{"time": date(r.Time), "assets": assets, "findings": findings, "issues": issues})
}

// cell makes text from scanned data safe to put in a table: one line, with
// no markup of its own.
func cell(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case !strconv.IsPrint(r):
			b.WriteRune(' ')
		case strings.ContainsRune("\\`*[]<>|", r):
			b.WriteRune('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// WriteMarkdown writes the findings, gravest first, and what could not be
// read.
func (r *Report) WriteMarkdown(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Cryptographic inventory\n\nReference time %s: %d assets, %d findings, %d items not read.\n",
		date(r.Time), len(r.Assets), len(r.Findings), len(r.Issues))
	if len(r.Findings) > 0 {
		b.WriteString("\n## Fix list\n\n| Severity | Location | Reason | Action | By | Command |\n|---|---|---|---|---|---|\n")
		findings := slices.Clone(r.Findings)
		slices.SortStableFunc(findings, func(x, y Finding) int { return int(y.Severity) - int(x.Severity) })
		for _, f := range findings {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", f.Severity, cell(f.Location), f.Reason, f.Verb,
				cell(f.Deadline), cell(f.Command))
		}
	}
	if len(r.Issues) > 0 {
		b.WriteString("\n## Not read\n\n| Location | Why | Detail |\n|---|---|---|\n")
		for _, i := range r.Issues {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", cell(i.Location), i.Kind, cell(i.Detail))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// primitive is the CycloneDX name of what an algorithm does.
func primitive(u AlgorithmUse) string {
	switch u.Role {
	case policy.RoleSignature:
		return "signature"
	case policy.RoleKeyEstablishment:
		if u.Class == policy.PostQuantum {
			return "kem"
		}
		if u.Class == policy.Hybrid {
			return "combiner"
		}
		return "key-agree"
	case policy.RolePublicKeyEncryption:
		return "pke"
	case policy.RoleHash:
		return "hash"
	case policy.RoleCipher:
		switch {
		case strings.HasSuffix(u.Name, "GCM") || strings.HasSuffix(u.Name, "CCM") || strings.HasSuffix(u.Name, "Poly1305"):
			return "ae"
		case u.Name == "RC4":
			return "stream-cipher"
		}
		return "block-cipher"
	}
	return "unknown"
}

func materialType(k Kind) string {
	switch k {
	case PrivateKey:
		return "private-key"
	case PublicKey, CertificateRequest:
		return "public-key"
	case Signature, Timestamp, RevocationList, OCSPResponse:
		return "signature"
	case EncryptedData:
		return "ciphertext"
	}
	return "other"
}

// WriteCBOM writes the inventory as a CycloneDX 1.6 cryptography bill of
// materials (ECMA-424). The same report always gives the same document.
func (r *Report) WriteCBOM(w io.Writer) error {
	components, dependencies := []object{}, []object{}
	algorithms := map[string]string{}
	algorithm := func(u AlgorithmUse) string {
		key := fmt.Sprintf("%s|%d|%s|%d", u.Name, u.Bits, u.Curve, u.Role)
		if ref, ok := algorithms[key]; ok {
			return ref
		}
		ref := "algorithm-" + strconv.Itoa(len(algorithms)+1)
		algorithms[key] = ref
		p := object{"primitive": primitive(u)}
		if u.Bits > 0 {
			p["parameterSetIdentifier"] = strconv.Itoa(u.Bits)
		}
		if u.Curve != "" {
			p["curve"] = u.Curve
		}
		crypto := object{"assetType": "algorithm", "algorithmProperties": p}
		if u.OID != "" {
			crypto["oid"] = u.OID
		}
		components = append(components, object{"type": "cryptographic-asset", "bom-ref": ref, "name": u.Name,
			"cryptoProperties": crypto,
			"properties":       []object{{"name": "onecrypto:class", "value": u.Class.String()}}})
		return ref
	}
	findings := map[string]Finding{}
	for _, f := range r.Findings {
		findings[f.Asset] = f
	}
	for _, a := range r.Assets {
		var on []string
		for _, u := range a.Algorithms {
			if ref := algorithm(u); !slices.Contains(on, ref) {
				on = append(on, ref)
			}
		}
		var crypto object
		switch a.Kind {
		case Certificate:
			p := object{"certificateFormat": "X.509"}
			if a.Usage == SSH {
				p["certificateFormat"] = "OpenSSH"
			}
			if a.Name != "" {
				p["subjectName"] = a.Name
			}
			if !a.NotAfter.IsZero() {
				p["notValidAfter"] = date(a.NotAfter)
			}
			crypto = object{"assetType": "certificate", "certificateProperties": p}
		case Endpoint:
			crypto = object{"assetType": "protocol", "protocolProperties": object{"type": "tls"}}
		default:
			crypto = object{"assetType": "related-crypto-material",
				"relatedCryptoMaterialProperties": object{"type": materialType(a.Kind)}}
		}
		properties := []object{{"name": "onecrypto:kind", "value": string(a.Kind)}}
		if f, ok := findings[a.ID]; ok {
			properties = append(properties, object{"name": "onecrypto:verb", "value": string(f.Verb)},
				object{"name": "onecrypto:reason", "value": string(f.Reason)})
		}
		name := a.Name
		if name == "" {
			name = string(a.Kind)
		}
		components = append(components, object{"type": "cryptographic-asset", "bom-ref": a.ID, "name": name,
			"cryptoProperties": crypto, "properties": properties,
			"evidence": object{"occurrences": []object{{"location": a.Location}}}})
		on = append(on, a.DependsOn...)
		if len(on) > 0 {
			dependencies = append(dependencies, object{"ref": a.ID, "dependsOn": on})
		}
	}
	bom := object{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components,
		"dependencies": dependencies}
	if !r.Time.IsZero() {
		bom["metadata"] = object{"timestamp": date(r.Time)}
	}
	// A name for the document, from its content: an RFC 9562 version 8 UUID.
	content, err := json.Marshal(bom)
	if err != nil {
		return err
	}
	h := sha256.Sum256(content)
	h[6], h[8] = h[6]&0x0f|0x80, h[8]&0x3f|0x80
	bom["serialNumber"] = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
	return writeJSON(w, bom)
}
