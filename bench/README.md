# Benchmarks and timing measurements

A module of its own, so that the libraries compared with are never dependencies
of onecrypto. It needs Go 1.27, which some of them require.

## Speed

Each row times one public call of onecrypto and of another pure-Go library with
the same settings. Where the two cannot be made equal, a comment beside the row
says how. Before a row is timed, a test shows that both sides do the same work:
each reads what the other wrote, or both give the same bytes.

```
go run ./cmd/compare -o speed.txt -raw speed.raw   # every row, 6 repetitions
go run ./cmd/compare -count 0                      # every side once
go run ./cmd/compare -bench 'CMS|Age'              # some groups
go run ./cmd/compare -tags purego                  # both sides without assembly
go test .                                          # only the agreement checks
```

The report gives the machine, Go version, load, what else the machine was doing
(`-conditions`) and the ratio ours/theirs of the median times. The two sides of
a row run in turn within each repetition, so that both see the same machine.
The large OpenPGP rows use 1 GiB; `ONECRYPTO_BENCH_LARGE` sets another number
of bytes. A whole run takes well over half an hour.

Runs on a shared machine differ, so each side has a spread: the width of its
repetitions' times without the one furthest from their median, which keeps one
disturbed run from deciding. A row is a **tie** if the two medians differ by no
more than the larger of the two spreads, or if a side ran fewer than three
times; otherwise ours is **faster** or **slower**.

`-tags purego` builds both sides without assembly. The tag also turns off the
assembly of the standard library, which both sides use.

| Rows | Against |
|---|---|
| ChaCha20-Poly1305, Argon2, scrypt | golang.org/x/crypto |
| Ed448, X448, ML-DSA, SLH-DSA, ML-KEM-512 | github.com/cloudflare/circl |
| OpenPGP, OCB, EAX | github.com/ProtonMail/go-crypto |
| CMS | github.com/digitorus/pkcs7, github.com/smallstep/pkcs7 |
| PKCS#12 | software.sslmate.com/src/go-pkcs12 |
| Certificates | crypto/x509 |
| age | filippo.io/age |
| minisign | github.com/jedisct1/go-minisign |
| Camellia | github.com/aead/camellia, github.com/dgryski/go-camellia |
| LMS | github.com/trailofbits/lms-go |
| XMSS | github.com/bwesterb/go-xmssmt |
| XML signatures | github.com/russellhaering/goxmldsig |
| AdES (XAdES, CAdES) | github.com/ryftcore/dss-go |
| Time-stamps | github.com/digitorus/timestamp |

The versions are those in `go.mod`.

## Constant time

`timing` measures, in the way of dudect, whether the time of an operation on
secrets differs between two classes of input. `go test ./...` never runs it.
Run it on a quiet machine:

```
go run ./timing                       # every target, two minutes each
go run ./timing -run '^mlkem' -time 10m
go run ./timing -dry                  # run every input once, time nothing
```

It stops if its two controls, a comparison that leaks and one that does not,
are not told apart. It ends with status 1 when a target is reported as LEAK.
"suspect" (|t| between 4.5 and 10) calls for a longer run.
