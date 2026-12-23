module recursiveai.org/go/onecrypto/cmd/onecrypto

go 1.24

require (
	recursiveai.org/go/onecrypto v0.0.0
	recursiveai.org/go/onecrypto/pdf v0.0.0
)

require recursiveai.org/go/onepdf v1.0.2 // indirect

// The modules are not published yet: build against the copies around this one.
// These lines must go, for real versions above, before the release: go install
// refuses a module that has them.
replace (
	recursiveai.org/go/onecrypto => ../../
	recursiveai.org/go/onecrypto/pdf => ../../pdf
)
