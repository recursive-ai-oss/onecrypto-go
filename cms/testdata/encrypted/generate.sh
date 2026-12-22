#!/bin/sh
# Regenerates the encrypted messages in this directory with the openssl
# command. The keys are throwaway test keys made for these messages; each is
# written beside them, unencrypted, so that the tests can open the messages.
set -eu
out=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
cd "$t"
exec </dev/null
printf 'Content-Type: text/plain\r\n\r\nSphinx of black quartz, judge my vow.\r\n' > content.txt
cp content.txt "$out/content.txt"

recipient() { # name usage keyargs...
	n=$1; u=$2; shift 2
	openssl req -x509 -nodes -newkey "$@" -keyout "$n.pem" -out "$n.crt" -days 36500 -sha256 \
		-subj "/O=Example/CN=$n" -addext "keyUsage=critical,$u" 2>/dev/null
	openssl x509 -in "$n.crt" -outform DER -out "$out/$n.cer"
	openssl pkcs8 -topk8 -nocrypt -in "$n.pem" -outform DER -out "$out/$n.key"
}
recipient rsa keyEncipherment rsa:2048
recipient p256 keyAgreement ec -pkeyopt ec_paramgen_curve:P-256
recipient p384 keyAgreement ec -pkeyopt ec_paramgen_curve:P-384
recipient p521 keyAgreement ec -pkeyopt ec_paramgen_curve:P-521

# An X25519 key cannot sign its own certificate.
openssl genpkey -algorithm ed25519 -out issuer.pem
openssl genpkey -algorithm x25519 -out x25519.pem
openssl pkey -in x25519.pem -pubout -out x25519.pub
printf 'keyUsage=critical,keyAgreement\nsubjectKeyIdentifier=hash\n' > x25519.ext
openssl x509 -new -force_pubkey x25519.pub -signkey issuer.pem -subj /O=Example/CN=x25519 -days 36500 \
	-extfile x25519.ext -outform DER -out "$out/x25519.cer"
openssl pkcs8 -topk8 -nocrypt -in x25519.pem -outform DER -out "$out/x25519.key"

# The key-encryption keys are the first 16, 24 and 32 bytes of this.
kek=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
kekid=c0c1c2c3c4

enc() { # output args...
	o=$1; shift
	openssl cms -encrypt -binary -in content.txt -outform DER -out "$out/$o.der" "$@"
}
for c in aes-128 aes-192 aes-256; do
	for mode in cbc gcm; do
		enc "rsa-v15-$c-$mode" "-$c-$mode" -recip rsa.crt
	done
done
for md in sha1 sha256 sha384 sha512; do
	enc "rsa-oaep-$md" -aes-256-gcm -recip rsa.crt -keyopt rsa_padding_mode:oaep -keyopt "rsa_oaep_md:$md"
done
enc rsa-oaep-label -aes-128-cbc -recip rsa.crt -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 \
	-keyopt rsa_mgf1_md:sha384 -keyopt rsa_oaep_label:6c6162656c
enc rsa-oaep-keyid -aes-256-cbc -keyid -recip rsa.crt -keyopt rsa_padding_mode:oaep
for curve in p256 p384 p521; do
	for md in sha1 sha224 sha256 sha384 sha512; do
		enc "ecdh-$curve-$md" -aes-256-cbc -recip "$curve.crt" -keyopt "ecdh_kdf_md:$md" -aes256-wrap
	done
	enc "ecdh-$curve-gcm" -aes-128-gcm -recip "$curve.crt" -keyopt ecdh_kdf_md:sha256
done
enc ecdh-keyid -aes-192-cbc -keyid -recip p256.crt
enc ecdh-des3 -des-ede3-cbc -recip p256.crt
for bits in 128 192 256; do
	k=$(printf %.$((bits / 4))s "$kek")
	enc "kek-$bits-cbc" -aes-256-cbc -secretkey "$k" -secretkeyid "$kekid"
	enc "kek-$bits-gcm" -aes-256-gcm -secretkey "$k" -secretkeyid "$kekid"
done
enc password-cbc -aes-256-cbc -pwri_password secret
enc password-128 -aes-128-cbc -pwri_password secret
enc several -aes-256-gcm -secretkey "$kek" -secretkeyid "$kekid" -recip rsa.crt -recip p256.crt
enc indefinite -aes-256-cbc -stream -recip rsa.crt
enc indefinite-gcm -aes-256-gcm -stream -recip p384.crt
for c in des-ede3-cbc rc2-40-cbc rc2-64-cbc rc2-cbc; do
	enc "legacy-$c" "-$c" -recip rsa.crt -provider default -provider legacy
done
openssl version > "$out/VERSION"
