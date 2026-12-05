#!/bin/sh
# Prueba la instalación de Selene desde cero en un Alpine limpio (Docker):
# instalación, idempotencia, permisos, respaldo y restauración (incluidos
# archivos hostiles) y limpieza para clonar. No toca el sistema anfitrión.
#
#   deploy/test/probar-instalacion-limpia.sh [versión-de-alpine]    (por defecto 3.24)
#
# Requiere docker (el contenedor corre --privileged para poder cargar nftables
# y sysctl en su propio espacio de red) y python3.
set -eu
cd "$(dirname "$0")/../.."
ALPINE=${1:-3.24}
deploy/build.sh >/dev/null
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT INT TERM
mkdir "$T/hostiles"
# Archivos hostiles de verdad (el tar de BusyBox no soporta --transform).
python3 -I - "$T/hostiles" <<'PY'
import sys, tarfile, io
out = sys.argv[1]
def mk(name, extra):
    with tarfile.open(f"{out}/{name}.tar.gz", "w:gz") as t:
        for member, data in [("./selene.db", b"SQLite format 3\x00falso")] + extra:
            ti = tarfile.TarInfo(member); ti.size = len(data); t.addfile(ti, io.BytesIO(data))
mk("traversal",        [("../../evil", b"x")])
mk("traversal-medio",  [("./a/../../evil2", b"x")])
mk("traversal-en-ssh", [("./ssh/../../evil3", b"x")])
mk("absoluta",         [("/tmp/pwned", b"x")])
mk("entrada-ajena",    [("./otro", b"x")])
PY
docker run --rm --privileged \
	-v "$PWD/dist:/pkg:ro" -v "$T/hostiles:/h:ro" \
	-v "$PWD/deploy/test/dentro-del-contenedor.sh:/t.sh:ro" \
	"alpine:$ALPINE" sh /t.sh
