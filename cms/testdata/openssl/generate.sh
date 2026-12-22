#!/bin/sh
# Regenerates the messages in this directory with the openssl command. Keys are
# throwaway: they are made in a temporary directory and deleted with it.
set -eu
out=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
cd "$t"
printf 'Content-Type: text/plain\r\n\r\nThe quick brown fox jumps over the lazy dog.\r\n' > content.txt
cp content.txt "$out/content.txt"

ca() {
	openssl req -x509 -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.pem" -days 36500 -sha256 \
		-subj "/O=Example/CN=$1" -addext basicConstraints=critical,CA:TRUE \
		-addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
}
ca root
ca other
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=emailProtection\nsubjectKeyIdentifier=hash\n' > leaf.ext
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,keyEncipherment\nsubjectKeyIdentifier=hash\n' > enc.ext
leaf() { # name extfile keyargs...
	n=$1; x=$2; shift 2
	openssl req -new -nodes -newkey "$@" -keyout "$n.key" -out "$n.csr" -subj "/O=Example/CN=$n" 2>/dev/null
	openssl x509 -req -in "$n.csr" -CA root.pem -CAkey root.key -CAcreateserial -days 36500 -sha256 \
		-extfile "$x" -out "$n.pem" 2>/dev/null
}
leaf rsa leaf.ext rsa:2048
leaf p256 leaf.ext ec -pkeyopt ec_paramgen_curve:P-256
leaf p384 leaf.ext ec -pkeyopt ec_paramgen_curve:P-384
leaf p521 leaf.ext ec -pkeyopt ec_paramgen_curve:P-521
leaf ed25519 leaf.ext ed25519
leaf noSigning enc.ext rsa:2048

sign() { # output signer md args...
	o=$1; s=$2; md=$3; shift 3
	openssl cms -sign -binary -in content.txt -signer "$s.pem" -inkey "$s.key" -md "$md" \
		-outform DER -out "$out/$o.der" "$@"
}
for md in sha1 sha256 sha384 sha512 md5; do sign "rsa-$md" rsa $md -nodetach; done
sign rsa-detached rsa sha256
sign rsa-noattr rsa sha256 -nodetach -noattr
sign rsa-noattr-detached rsa sha256 -noattr
sign rsa-keyid rsa sha256 -nodetach -keyid
sign rsa-stream rsa sha256 -nodetach -stream
sign rsa-pss rsa sha256 -nodetach -keyopt rsa_padding_mode:pss
sign rsa-pss-sha384 rsa sha384 -nodetach -keyopt rsa_padding_mode:pss -keyopt rsa_pss_saltlen:48
sign rsa-nocerts rsa sha256 -nodetach -nocerts
sign p256 p256 sha256 -nodetach
sign p256-detached p256 sha256
sign p256-noattr p256 sha256 -nodetach -noattr
sign p384 p384 sha384 -nodetach
sign p521 p521 sha512 -nodetach
sign ed25519 ed25519 sha512 -nodetach
sign ed25519-detached ed25519 sha512
sign two-signers rsa sha256 -nodetach -signer p256.pem -inkey p256.key
sign no-signing-usage noSigning sha256 -nodetach
sign cades p256 sha256 -nodetach -cades
openssl crl2pkcs7 -nocrl -certfile rsa.pem -certfile root.pem -outform DER -out "$out/certs-only.der"

for n in root other rsa p256; do openssl x509 -in "$n.pem" -outform DER -out "$out/$n.cer"; done
openssl version > "$out/VERSION"
