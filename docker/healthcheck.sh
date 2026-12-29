#!/bin/bash
# Healthcheck dell'immagine: GET /health sul server locale, senza curl
# (l'immagine non lo installa). /health è fuori da /api: non serve il token,
# ma l'header Host deve essere fra gli ALLOWED_HOSTS (l'entrypoint aggiunge
# localhost).
set -eu
exec 3<>"/dev/tcp/127.0.0.1/${PORT:-8080}"
printf 'GET /health HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n' >&3
read -r -t 4 _ status _ <&3
[ "$status" = "200" ]
