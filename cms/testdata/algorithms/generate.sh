#!/bin/sh
# Regenerates the messages in this directory with the openssl command: digest,
# padding and key forms beyond those next door. Keys are throwaway and every
# certificate is self-signed.
set -eu
out=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
cd "$t"
cp "$out/../openssl/content.txt" content.txt

key() { # name md keyargs...
	n=$1; md=$2; shift 2
	openssl req -x509 -nodes -newkey "$@" -keyout "$n.key" -out "$n.pem" -days 36500 "-$md" \
		-subj "/O=Example/CN=$n" -addext keyUsage=critical,digitalSignature 2>/dev/null
}
sign() { # output signer md args...
	o=$1; s=$2; md=$3; shift 3
	openssl cms -sign -binary -in content.txt -signer "$s.pem" -inkey "$s.key" -md "$md" \
		-nodetach -outform DER -out "$out/$o.der" "$@"
}
key rsa sha256 rsa:2048
key p256 sha256 ec -pkeyopt ec_paramgen_curve:P-256
key pss sha256 rsa-pss -pkeyopt rsa_keygen_bits:2048
key pss384 sha384 rsa-pss -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_pss_keygen_md:sha384 \
	-pkeyopt rsa_pss_keygen_mgf1_md:sha384 -pkeyopt rsa_pss_keygen_saltlen:48

for md in sha3-256 sha3-384 sha3-512; do
	sign "rsa-$md" rsa $md
	sign "p256-$md" p256 $md
done
sign rsa-pss-salt0 rsa sha256 -keyopt rsa_padding_mode:pss -keyopt rsa_pss_saltlen:0
sign rsa-pss-mgf1-sha1 rsa sha256 -keyopt rsa_padding_mode:pss -keyopt rsa_mgf1_md:sha1
sign rsa-pss-mgf1-sha512-salt0 rsa sha256 -keyopt rsa_padding_mode:pss -keyopt rsa_mgf1_md:sha512 -keyopt rsa_pss_saltlen:0
sign rsa-pss-salt-max rsa sha256 -keyopt rsa_padding_mode:pss -keyopt rsa_pss_saltlen:max
sign pss-key pss sha256 -keyopt rsa_padding_mode:pss
sign pss-key-restricted pss384 sha384 -keyopt rsa_padding_mode:pss
openssl version > "$out/VERSION"
