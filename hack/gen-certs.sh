#!/usr/bin/env bash
set -euo pipefail
SERVICE="${SERVICE:-pod-guard}"
NAMESPACE="${NAMESPACE:-pod-guard}"
OUTDIR="${OUTDIR:-./certs}"
DAYS="${DAYS:-365}"
mkdir -p "$OUTDIR"; cd "$OUTDIR"
CN="${SERVICE}.${NAMESPACE}.svc"
openssl genrsa -out ca.key 4096 >/dev/null 2>&1
openssl req -x509 -new -nodes -key ca.key -sha256 -days "$DAYS" -subj "/CN=pod-guard-ca" -out ca.crt >/dev/null 2>&1
openssl genrsa -out tls.key 4096 >/dev/null 2>&1
cat > csr.conf <<CONF
[req]
req_extensions = v3_req
distinguished_name = dn
prompt = no
[dn]
CN = ${CN}
[v3_req]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names
[alt_names]
DNS.1 = ${SERVICE}
DNS.2 = ${SERVICE}.${NAMESPACE}
DNS.3 = ${SERVICE}.${NAMESPACE}.svc
CONF
openssl req -new -key tls.key -subj "/CN=${CN}" -config csr.conf -out tls.csr >/dev/null 2>&1
openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out tls.crt -days "$DAYS" -sha256 -extensions v3_req -extfile csr.conf >/dev/null 2>&1
echo "caBundle (base64):"; base64 -w0 ca.crt; echo
