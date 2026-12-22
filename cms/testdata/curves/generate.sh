#!/bin/sh
# Messages made by OpenSSL with the curves the standard library has no keys
# for. Set OPENSSL to the binary; run in this directory.
set -eu
o=${OPENSSL:-openssl}
printf 'Messages signed and encrypted with Ed448, X448 and Brainpool keys.\r\n' > content.txt
$o genpkey -algorithm ed448 -out ed448.pem
$o req -x509 -new -key ed448.pem -subj /CN=ed448 -days 36500 -out ed448.cer.pem
$o cms -sign -binary -nodetach -md shake256 -in content.txt -signer ed448.cer.pem -inkey ed448.pem -outform DER -out ed448.der
for n in 256 384 512; do
	$o genpkey -algorithm EC -pkeyopt ec_paramgen_curve:brainpoolP${n}r1 -out bp$n.pem
	$o req -x509 -new -key bp$n.pem -subj /CN=bp$n -days 36500 -addext keyUsage=digitalSignature,keyAgreement -out bp$n.cer.pem
	md=sha$n; [ $n != 512 ] || md=sha512
	$o cms -sign -binary -nodetach -md $md -in content.txt -signer bp$n.cer.pem -inkey bp$n.pem -outform DER -out bp$n-signed.der
	$o cms -encrypt -binary -aes-256-gcm -in content.txt -recip bp$n.cer.pem -keyopt ecdh_kdf_md:$md -outform DER -out bp$n-enveloped.der
done
$o genpkey -algorithm x448 -out x448.pem
$o pkey -in x448.pem -pubout -out x448.pub.pem
$o x509 -new -force_pubkey x448.pub.pem -key ed448.pem -subj /CN=x448 -set_issuer /CN=ed448 -days 36500 -out x448.cer.pem 2>/dev/null ||
	$o x509 -new -force_pubkey x448.pub.pem -signkey ed448.pem -subj /CN=x448 -days 36500 -out x448.cer.pem
for k in ed448 bp256 bp384 bp512 x448; do
	$o pkcs8 -topk8 -nocrypt -in $k.pem -outform DER -out $k.key
	$o x509 -in $k.cer.pem -outform DER -out $k.cer
done
rm -f *.pem
