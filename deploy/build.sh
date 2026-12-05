#!/bin/sh
# Genera el paquete de instalación para Alpine: dist/selene-alpine.tar.gz
#   deploy/build.sh
# Se copia a Macgtw, se extrae y se ejecuta ./install.sh como root.
set -eu
cd "$(dirname "$0")/.."
D=dist/selene
rm -rf dist && mkdir -p "$D/init.d"
for b in selened selene-web; do
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "$D/$b" "./cmd/$b"
done
cp deploy/alpine/install.sh deploy/alpine/selenectl deploy/alpine/selene-passwd deploy/alpine/selene-dhcp-hook \
   deploy/alpine/selene-backup deploy/alpine/selene-restore deploy/alpine/selene-limpiar-para-clonar "$D/"
cp deploy/alpine/selene.toml "$D/selene.toml"
cp deploy/alpine/init.d/selened deploy/alpine/init.d/selene-web "$D/init.d/"
tar -C dist -czf dist/selene-alpine.tar.gz selene
echo "paquete: dist/selene-alpine.tar.gz"
tar -tzf dist/selene-alpine.tar.gz
