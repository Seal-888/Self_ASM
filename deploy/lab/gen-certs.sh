#!/bin/sh
# 랩용 자체서명 인증서 생성 (10일 유효 → "30일 내 만료" 규칙과 자체서명 탐지 확인용)
set -eu
DIR="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$DIR"
openssl req -x509 -newkey rsa:2048 -nodes -days 10 \
  -keyout "$DIR/lab.key" -out "$DIR/lab.crt" \
  -subj "/CN=lab-web.asm.local/O=ASM Lab" \
  -addext "subjectAltName=DNS:lab-web.asm.local,IP:172.30.0.10" 2>/dev/null
chmod 644 "$DIR/lab.key" "$DIR/lab.crt"
echo "generated $DIR/lab.crt (expires: $(openssl x509 -enddate -noout -in "$DIR/lab.crt" | cut -d= -f2))"
