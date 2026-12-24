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

Each line gives a target, its verdict, the largest |t| of Welch's t-test and
the test that gave it, the number of measurements of each class, and the mean
of the second class less that of the first.

- **ok** (|t| below 4.5): no difference was seen with this many measurements on
  this machine. It is not a proof that there is none.
- **suspect** (4.5 to 10): run the target longer, and again. A difference that
  stays is one to explain, whatever its size.
- **LEAK** (10 and above): the two classes take different times. That the
  secret is the cause still has to be shown: the classes may also differ in
  what the untimed preparation did, or in where their inputs lie in memory.
  The program ends with status 1.

A run counts only if both controls come out right: the comparison that stops at
the first difference must be reported, and the constant-time one must be "ok".
Otherwise the program stops. The constant-time control can fail on some cores
of a machine and pass on others, by less than a nanosecond and for reasons not
known; pin the program to one core (`taskset -c 2 go run ./timing`) and try
another if it does.
