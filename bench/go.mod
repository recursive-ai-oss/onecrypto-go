module recursiveai.org/go/onecrypto/bench

go 1.27.0

require (
	filippo.io/age v1.4.0
	github.com/ProtonMail/go-crypto v1.5.2
	github.com/aead/camellia v0.0.0-20160715082721-02c306d3605b
	github.com/beevik/etree v1.7.0
	github.com/bwesterb/go-xmssmt v1.6.2
	github.com/cloudflare/circl v1.6.5
	github.com/dgryski/go-camellia v0.0.0-20191119043421-69a8a13fb23d
	github.com/digitorus/pkcs7 v0.0.0-20261207145846-7cfcfa4eef35
	github.com/digitorus/timestamp v0.0.0-20260914073129-b4b58b92aa51
	github.com/jedisct1/go-minisign v0.3.2
	github.com/russellhaering/goxmldsig v1.6.1
	github.com/ryftcore/dss-go/dss v0.1.0
	github.com/smallstep/pkcs7 v0.3.0
	github.com/trailofbits/lms-go v0.0.0-20250218220503-d2f2806cebf9
	golang.org/x/crypto v0.62.0
	recursiveai.org/go/onecrypto v0.0.0
	software.sslmate.com/src/go-pkcs12 v0.8.0
)

require (
	filippo.io/hpke v0.4.0 // indirect
	github.com/bwesterb/byteswriter v1.0.0 // indirect
	github.com/bwesterb/go-and v0.4.1 // indirect
	github.com/cespare/xxhash v1.1.0 // indirect
	github.com/edsrzf/mmap-go v1.2.0 // indirect
	github.com/jonboulle/clockwork v0.5.0 // indirect
	github.com/nightlyone/lockfile v1.0.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

// The main module is not published yet: build against the copy around this one.
replace recursiveai.org/go/onecrypto => ../
