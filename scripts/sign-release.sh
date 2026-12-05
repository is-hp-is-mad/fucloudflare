#!/bin/sh
# Sign a release binary the way `fucf release-sign` does, with openssl
# alone: the signer never runs the binary it signs.
#
#   FUCF_RELEASE_SIGNING_KEY=<private key from fucf release-keygen> \
#     scripts/sign-release.sh fucf-linux-x86_64 > fucf-linux-x86_64.sig
#
# Prints the signature (2.<unix seconds>.<base64url>), which the nodes check
# against the public key they are given with --release-key.
set -eu

binary=${1:?usage: sign-release.sh BINARY}
key=${FUCF_RELEASE_SIGNING_KEY:?FUCF_RELEASE_SIGNING_KEY is not set}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
umask 077

b64url_decode() {
	s=$(printf '%s' "$1" | tr -d ' \n\r' | tr '_-' '/+')
	case $(( ${#s} % 4 )) in
	2) s="$s==" ;;
	3) s="$s=" ;;
	esac
	printf '%s' "$s" | base64 -d
}

b64url() {
	base64 -w0 | tr '/+' '_-' | tr -d '='
}

# the key is PKCS#8 as ring writes it (v2, with the public key in it),
# which openssl does not read: take the seed and write it as v1
b64url_decode "$key" > "$work/pkcs8"
[ "$(od -An -tx1 -j12 -N4 "$work/pkcs8" 2>/dev/null | tr -d ' \n')" = 04220420 ] || { echo "FUCF_RELEASE_SIGNING_KEY is not a key from fucf release-keygen" >&2; exit 1; }
{
	printf '\060\056\002\001\000\060\005\006\003\053\145\160\004\042\004\040'
	dd if="$work/pkcs8" bs=1 skip=16 count=32 2>/dev/null
} > "$work/key.der"
sha256=$(sha256sum "$binary" | cut -d' ' -f1)
at=$(date +%s)
printf 'fucf release v2 %s signed %s' "$sha256" "$at" > "$work/statement"
openssl pkeyutl -sign -inkey "$work/key.der" -keyform DER -rawin -in "$work/statement" -out "$work/sig"
# check it before it goes anywhere
openssl pkey -in "$work/key.der" -inform DER -pubout -out "$work/pub.pem"
openssl pkeyutl -verify -pubin -inkey "$work/pub.pem" -rawin -in "$work/statement" -sigfile "$work/sig" > /dev/null
printf '2.%s.%s\n' "$at" "$(b64url < "$work/sig")"
