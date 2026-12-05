#!/bin/sh
# Lo ejecuta probar-instalacion-limpia.sh dentro de un Alpine limpio.
set -u
FALLAS=0
ok() { if [ "$1" = 0 ]; then echo "OK    $2"; else echo "FALLA $2"; FALLAS=$((FALLAS + 1)); fi; }
no() { if [ "$1" != 0 ]; then echo "OK    $2"; else echo "FALLA $2"; FALLAS=$((FALLAS + 1)); fi; }

apk add --no-progress openrc openssh >/dev/null 2>&1
mkdir /root/x && tar -C /root/x -xzf /pkg/selene-alpine.tar.gz && cd /root/x/selene

echo "== instalación limpia"
./install.sh >/tmp/i1.log 2>&1; ok $? "termina sin abortar"
id selene >/dev/null 2>&1; ok $? "usuario selene creado"
[ "$(stat -c '%U:%G %a' /etc/selene/selene.toml)" = "root:selene 640" ]; ok $? "selene.toml es root:selene 0640"
[ "$(stat -c '%U:%G %a' /var/lib/selene)" = "selene:selene 750" ]; ok $? "/var/lib/selene es selene:selene 0750"
M=0; for f in /usr/local/bin/selened /usr/local/bin/selene-web /usr/local/bin/selenectl /usr/local/bin/selene-passwd /usr/local/bin/selene-dhcp-hook /usr/local/sbin/selene-backup /usr/local/sbin/selene-restore /usr/local/sbin/selene-limpiar-para-clonar /etc/init.d/selened /etc/init.d/selene-web; do [ -x $f ] || { echo "   no ejecutable: $f"; M=1; }; done; ok $M "binarios, scripts y servicios instalados"
rc-update show 2>/dev/null | grep -q "selened.*default" && rc-update show | grep -q "selene-web.*default" && rc-update show | grep -q "dnsmasq.*default" && rc-update show | grep -q "nftables.*boot"; ok $? "servicios en el runlevel correcto (nftables en boot)"
grep -q "Generado por el instalador de Selene" /etc/nftables.nft; ok $? "/etc/nftables.nft reemplazado por el mínimo"
! grep -q "Generado por el instalador" /etc/nftables.pre-selene && grep -q "table inet filter" /etc/nftables.pre-selene; ok $? "el nftables.nft original de Alpine quedó respaldado"
grep -q "hook forward" /etc/nftables.d/selene-boot.nft && grep -q "policy drop" /etc/nftables.d/selene-boot.nft; ok $? "esqueleto de arranque con forward en drop"
nft -c -f /etc/nftables.nft; ok $? "nft -c valida las reglas de arranque"
dnsmasq --test --conf-file=/etc/dnsmasq.conf >/dev/null 2>&1; ok $? "dnsmasq.conf generado es válido"
grep -q "ip_forward = 1" /etc/sysctl.d/selene.conf; ok $? "sysctl de reenvío instalado"

echo "== segunda corrida (idempotencia)"
cp /etc/nftables.pre-selene /tmp/pre.antes
echo "# editado por el administrador" >> /etc/selene/selene.toml
./install.sh >/tmp/i2.log 2>&1; ok $? "termina sin abortar"
grep -q "editado por el administrador" /etc/selene/selene.toml; ok $? "no pisa el selene.toml del administrador"
cmp -s /etc/nftables.pre-selene /tmp/pre.antes; ok $? "no pisa el respaldo del nftables.nft original"
[ "$(ls /etc/dnsmasq.conf.pre-selene.* 2>/dev/null | wc -l)" -le 1 ]; ok $? "no acumula respaldos de dnsmasq.conf sin cambios"

echo "== respaldo y restauración"
printf '#!/bin/sh\necho "[rc-service $*]" >> /tmp/rc.log\n' > /usr/local/bin/rc-service; chmod +x /usr/local/bin/rc-service
selenectl tpl-new plantilla-original >/dev/null 2>&1; ok $? "selenectl crea datos (la base nace como selene)"
selene-backup /root/r1.tar.gz >/dev/null 2>&1; ok $? "selene-backup genera el respaldo"
[ "$(stat -c %a /root/r1.tar.gz)" = 600 ]; ok $? "el respaldo es 0600 (contiene secretos)"
selene-backup /root/r1.tar.gz >/dev/null 2>&1; no $? "se niega a sobrescribir un respaldo existente"
selenectl tpl-new plantilla-posterior >/dev/null 2>&1
selene-restore /root/r1.tar.gz --yes >/tmp/r.log 2>&1; ok $? "selene-restore restaura un respaldo propio"
su-exec selene /usr/local/bin/selened ctl rule-add tpl:plantilla-original allow ejemplo.com >/dev/null 2>&1; ok $? "lo anterior al respaldo existe tras restaurar"
su-exec selene /usr/local/bin/selened ctl rule-add tpl:plantilla-posterior allow ejemplo.com >/dev/null 2>&1; no $? "lo posterior al respaldo ya no existe"
ls /root/selene-antes-de-restaurar-*.tar.gz >/dev/null 2>&1; ok $? "guardó un respaldo de lo previo antes de restaurar"
[ "$(stat -c %U /var/lib/selene/selene.db)" = selene ]; ok $? "la base restaurada pertenece a selene"
grep -q stop /tmp/rc.log && grep -q start /tmp/rc.log; ok $? "detuvo y volvió a arrancar los servicios"
selenectl tpl-new sigue-aqui >/dev/null 2>&1   # el estado actual que los rechazos NO deben tocar

echo "== restauración con archivos hostiles (deben rechazarse por su contenido, no por no existir)"
for t in traversal traversal-medio traversal-en-ssh absoluta entrada-ajena; do
	[ -f /h/$t.tar.gz ] || { echo "FALLA falta el archivo de prueba $t"; FALLAS=$((FALLAS + 1)); continue; }
	out=$(selene-restore /h/$t.tar.gz --yes 2>&1); rc=$?
	if [ $rc -ne 0 ] && echo "$out" | grep -qE "rutas absolutas|entradas que un respaldo"; then
		echo "OK    $t: rechazado ($(echo "$out" | head -1 | cut -c1-72))"
	else echo "FALLA $t: rc=$rc salida=$(echo "$out" | head -2)"; FALLAS=$((FALLAS + 1)); fi
done
[ ! -e /evil ] && [ ! -e /evil2 ] && [ ! -e /evil3 ] && [ ! -e /tmp/pwned ]; ok $? "nada se escribió fuera del destino"
su-exec selene /usr/local/bin/selened ctl rule-add tpl:sigue-aqui allow ejemplo.com >/dev/null 2>&1; ok $? "los rechazos no tocaron la base actual"
selene-restore /no/existe.tar.gz --yes >/dev/null 2>&1; no $? "rechaza un archivo inexistente"
mkdir /tmp/h1 && echo x > /tmp/h1/cualquiera && tar -C /tmp/h1 -czf /root/no-selene.tar.gz .
selene-restore /root/no-selene.tar.gz --yes >/dev/null 2>&1; no $? "rechaza un .tar.gz que no es un respaldo de Selene"

echo "== limpieza para clonar (sobre un prefijo, sin tocar el sistema)"
R=/tmp/fakeroot; mkdir -p $R/var/lib/selene/ssh $R/var/lib/selene/tls $R/var/lib/misc $R/etc/ssh $R/root $R/etc/selene
touch $R/var/lib/selene/selene.db $R/var/lib/selene/selene.db-wal $R/var/lib/selene/ssh/id_ed25519 $R/var/lib/selene/tls/cert.pem $R/var/lib/misc/dnsmasq.leases $R/etc/ssh/ssh_host_ed25519_key $R/etc/ssh/sshd_config $R/root/.ash_history
echo "[admin]" > $R/etc/selene/selene.toml
SELENE_ROOT=$R selene-limpiar-para-clonar >/dev/null 2>&1; ok $? "termina"
[ ! -e $R/var/lib/selene/selene.db ] && [ ! -e $R/var/lib/selene/selene.db-wal ] && [ ! -d $R/var/lib/selene/ssh ] && [ ! -d $R/var/lib/selene/tls ] && [ ! -e $R/var/lib/misc/dnsmasq.leases ] && [ ! -e $R/etc/ssh/ssh_host_ed25519_key ] && [ ! -e $R/root/.ash_history ]; ok $? "borra base, clave SSH, certificado, leases, claves de host e historial"
[ -f $R/etc/selene/selene.toml ] && [ -f $R/etc/ssh/sshd_config ]; ok $? "conserva selene.toml y sshd_config"
[ -e /var/lib/selene/selene.db ]; ok $? "no tocó el sistema real"

echo
[ $FALLAS = 0 ] && echo "TODO BIEN" || echo "$FALLAS FALLA(S)"
exit $FALLAS
