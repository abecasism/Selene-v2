#!/bin/sh
# Instala (o actualiza) Selene en un Alpine Linux. Es idempotente.
#
#   ./install.sh [--start]
#
# Se ejecuta desde el directorio del paquete (donde están selened, selene-web y
# deploy/). Con --start arranca los servicios al terminar.
set -eu

START=no
[ "${1:-}" = "--start" ] && START=yes

HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "error: ejecuta como root" >&2; exit 1; }
[ -f /etc/alpine-release ] || { echo "error: este instalador es para Alpine Linux" >&2; exit 1; }
for f in selened selene-web init.d/selened init.d/selene-web selenectl selene-passwd selene-dhcp-hook selene-backup selene-restore selene-limpiar-para-clonar selene.toml; do
	[ -e "$HERE/$f" ] || { echo "error: falta $f en el paquete" >&2; exit 1; }
done

say() { printf '\n==> %s\n' "$*"; }

say "Paquetes"
apk add --no-progress nftables dnsmasq conntrack-tools su-exec >/dev/null

say "Usuario y directorios"
getent group selene >/dev/null || addgroup -S selene
getent passwd selene >/dev/null || adduser -S -D -H -h /var/lib/selene -s /sbin/nologin -G selene selene
install -d -o selene -g selene -m 0750 /var/lib/selene
# Si ya había datos (de una instalación manual como root), pasan al usuario del servicio.
chown -R selene:selene /var/lib/selene
install -d -o root -g selene -m 0750 /etc/selene
if [ ! -e /etc/selene/selene.toml ]; then
	install -o root -g selene -m 0640 "$HERE/selene.toml" /etc/selene/selene.toml
	echo "creado /etc/selene/selene.toml (todo comentado: ajústalo a tu entorno)"
else
	chown root:selene /etc/selene/selene.toml; chmod 0640 /etc/selene/selene.toml
	echo "se conserva /etc/selene/selene.toml existente"
fi

say "Binarios, servicios y utilidades"
install -d -m 0755 /usr/local/bin /usr/local/sbin
install -m 0755 "$HERE/selened" "$HERE/selene-web" /usr/local/bin/
install -m 0755 "$HERE/init.d/selened" "$HERE/init.d/selene-web" /etc/init.d/
install -m 0755 "$HERE/selenectl" "$HERE/selene-passwd" "$HERE/selene-dhcp-hook" /usr/local/bin/
install -m 0755 "$HERE/selene-backup" "$HERE/selene-restore" "$HERE/selene-limpiar-para-clonar" /usr/local/sbin/

say "Reenvío de paquetes (seguro: el esqueleto de arranque lo bloquea hasta que Selene cargue el firewall)"
cat > /etc/sysctl.d/selene.conf <<EOT
# Macgtw enruta entre la red de desarrollo y la salida.
net.ipv4.ip_forward = 1
EOT
sysctl -q -p /etc/sysctl.d/selene.conf

say "Esqueleto de firewall de arranque"
# El /etc/nftables.nft de Alpine define su propia tabla "inet filter" con input
# en drop (solo localhost, ICMP y lo establecido): con ella cargada, Macgtw
# dejaría de aceptar SSH, la UI, DHCP y DNS, porque un paquete debe ser aceptado
# por TODAS las tablas. Se reemplaza por uno mínimo (el original se guarda).
NFT_MARK="# Generado por el instalador de Selene"
if ! grep -q "$NFT_MARK" /etc/nftables.nft 2>/dev/null; then
	[ -e /etc/nftables.pre-selene ] || cp -p /etc/nftables.nft /etc/nftables.pre-selene
	cat > /etc/nftables.nft <<EOT
#!/usr/sbin/nft -f
$NFT_MARK (el original está en /etc/nftables.pre-selene).
# El firewall completo lo carga selened; esto solo cubre el arranque.
flush ruleset
include "/var/lib/nftables/*.nft"
include "/etc/nftables.d/*.nft"
EOT
	echo "/etc/nftables.nft reemplazado (original en /etc/nftables.pre-selene)"
fi
install -d /etc/nftables.d
/usr/local/bin/selened gen nft-boot > /etc/nftables.d/selene-boot.nft
nft -c -f /etc/nftables.nft

say "dnsmasq (solo DHCP, generado desde selene.toml y validado)"
/usr/local/bin/selened gen dnsmasq > /tmp/selene-dnsmasq.conf
# Se valida ANTES de instalarla: una configuración inválida dejaría a Macgtw sin DHCP.
dnsmasq --test --conf-file=/tmp/selene-dnsmasq.conf
if ! cmp -s /tmp/selene-dnsmasq.conf /etc/dnsmasq.conf 2>/dev/null; then
	[ -e /etc/dnsmasq.conf ] && cp -p /etc/dnsmasq.conf "/etc/dnsmasq.conf.pre-selene.$(date +%Y%m%d%H%M%S)"
	install -m 0644 /tmp/selene-dnsmasq.conf /etc/dnsmasq.conf
	echo "/etc/dnsmasq.conf actualizado"
fi
rm -f /tmp/selene-dnsmasq.conf
install -d /var/lib/misc

say "Servicios al arranque"
rc-update add sysctl boot >/dev/null 2>&1 || true
rc-update add nftables boot >/dev/null     # antes de la red: carga el esqueleto
rc-update add selened default >/dev/null
rc-update add dnsmasq default >/dev/null
rc-update add selene-web default >/dev/null

say "Comprobación"
/usr/local/bin/selened check || echo "(corrige lo anterior antes de arrancar los servicios)"

if [ "$START" = yes ]; then
	say "Arrancando"
	rc-service nftables restart >/dev/null 2>&1 || true
	rc-service selened restart
	rc-service dnsmasq restart
	rc-service selene-web restart
fi

cat <<EOT

Listo. Pasos siguientes:
  1. Revisa /etc/selene/selene.toml (los valores por defecto son los de VirtualBox con redes por defecto).
  2. Contraseña de la UI:             selene-passwd
     (o desactiva el login con web.auth = false en selene.toml; ver docs/INSTALACION.md)
  3. Arranca (si no usaste --start):  rc-service selened start && rc-service dnsmasq start && rc-service selene-web start
  4. Abre la UI en la dirección que indicó la comprobación ("la UI atenderá en ...") desde el host.
     El certificado es autofirmado: compara la huella con  grep sha256= /var/log/messages | tail -1
  5. Administración por CLI:          selenectl clients
Utilidades: selene-backup, selene-restore, selene-limpiar-para-clonar (en /usr/local/sbin).
No recargues el servicio "nftables" con Selene en marcha: Selene vuelve a cargar su firewall sola en
pocos segundos, pero hasta entonces los clientes quedan sin salida.
EOT
