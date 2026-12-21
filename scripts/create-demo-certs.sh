#!/bin/sh
set -eu
umask 077
out=${1:-certs}
mkdir "$out"
cd "$out"

openssl req -x509 -newkey rsa:2048 -noenc -sha256 -days 30 \
  -subj '/CN=Course Messenger Demo CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout ca.key -out ca.pem

for role in listener client; do
  openssl req -new -newkey rsa:2048 -noenc \
    -subj "/CN=course-messenger-$role" -keyout "$role.key" -out "$role.csr"
  {
    echo 'basicConstraints=critical,CA:FALSE'
    echo 'keyUsage=critical,digitalSignature,keyEncipherment'
    if [ "$role" = listener ]; then
      echo 'extendedKeyUsage=serverAuth'
      echo 'subjectAltName=DNS:course-messenger.local'
    else
      echo 'extendedKeyUsage=clientAuth'
    fi
  } > "$role.ext"
  openssl x509 -req -in "$role.csr" -CA ca.pem -CAkey ca.key \
    -CAcreateserial -days 30 -sha256 -extfile "$role.ext" -out "$role.pem"
done
