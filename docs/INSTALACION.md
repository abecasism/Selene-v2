# Instalación de Selene y Macgtw en un entorno real

Esta guía lleva de cero a un ecosistema funcionando: una VM `Macgtw` (Alpine Linux con Selene) que es la única salida de una o más VMs de desarrollo (`Macdev`). Está pensada para **VirtualBox sobre un host Windows**, que es el entorno actual, pero Macgtw no depende del hipervisor.

Qué está probado y qué no: el instalador y las utilidades se probaron desde cero en un Alpine limpio (ver el final), y todo el sistema funciona en un laboratorio VirtualBox, incluida una Carpeta Compartida real con un host Windows. Lo que **no** pude probar es crear las VMs desde el propio Windows: los pasos de VirtualBox son los de la interfaz gráfica y el fragmento de `VBoxManage` está sin probar.

## 1. Qué vas a tener

```
 Internet / red local
        |
   [ Host Windows ]
        |  Adaptador 1: NAT (salida)               Adaptador 3: Solo-anfitrión (administración)
        |                                           |
   +----+-------------------------------------------+----+
   |                    Macgtw (Alpine + Selene)          |   UI en https://192.168.56.2:8443
   +---------------------------+-------------------------+
                               | Adaptador 2: Red Interna "eco1-dev"
                  +------------+------------+
              Macdev_1     Macdev_2      ...
```

- Los `Macdev` no ven el host ni la red local: solo alcanzan a Macgtw, que reparte IPs por DHCP y bloquea todo por defecto.
- Desde la UI de Selene decides qué dominios e IPs puede alcanzar cada Macdev, ves lo que intenta, y abres terminal, archivos y puertos de cada VM.
- Cada ecosistema tiene su propio Macgtw, su propia Red Interna y su propia red Solo-anfitrión.

## 2. Qué necesitas

- Host con **VirtualBox 7.x** (Windows).
- La ISO **Alpine Linux "Standard" x86_64** (3.24 o posterior): <https://alpinelinux.org/downloads/>.
- El paquete de instalación `selene-alpine.tar.gz`. Se genera en una máquina con Go instalado, desde el repositorio:
  ```sh
  deploy/build.sh        # crea dist/selene-alpine.tar.gz
  ```
- 512 MB de RAM y 4 GB de disco para Macgtw. Es lo que usa el laboratorio, que sincronizó archivos de hasta 220 MiB sin problema: las copias van en streaming y no se cargan en memoria.

## 3. Redes de VirtualBox

**Solo-anfitrión (administración).** En VirtualBox: *Herramientas, Red* (o *Archivo, Administrador de red*), pestaña *Solo-anfitrión*. Debe existir un adaptador; por defecto el host recibe `192.168.56.1/24` y el servidor DHCP entrega `.101` a `.254`. Si no hay ninguno, créalo. Anota la IP del host en esa red: será el único administrador de Macgtw.

**Red Interna (desarrollo).** No se crea en ningún lado: basta con usar el mismo **nombre** (por ejemplo `eco1-dev`) en el Macgtw y en cada Macdev del ecosistema. VirtualBox distingue mayúsculas y minúsculas. Esa red no está conectada al host.

## 4. Crear la VM Macgtw

En VirtualBox, *Nueva*: tipo Linux (Other Linux, 64-bit), 1 CPU, 512 MB de RAM, disco de 4 GB. Antes de arrancar, en *Configuración, Red*:

| Adaptador | Conectado a | Para qué |
|---|---|---|
| **1** | NAT | salida a Internet (verá `eth0`) |
| **2** | Red Interna, nombre `eco1-dev` | la red de los Macdev (`eth1`) |
| **3** | Adaptador solo-anfitrión | administración (`eth2`) |

El **orden importa**: Alpine nombra las interfaces `eth0`, `eth1` y `eth2` en el orden de los adaptadores, y la configuración por defecto de Selene espera exactamente eso. En *Almacenamiento* monta la ISO de Alpine.

Quien prefiera la línea de comandos (sin probar desde Windows; ajusta el nombre del adaptador Solo-anfitrión al de tu instalación):
```
VBoxManage createvm --name Macgtw --ostype Linux_64 --register
VBoxManage modifyvm Macgtw --memory 512 --cpus 1 ^
  --nic1 nat ^
  --nic2 intnet --intnet2 eco1-dev ^
  --nic3 hostonly --hostonlyadapter3 "VirtualBox Host-Only Ethernet Adapter"
```
(Después hay que crear el disco y adjuntar la ISO, como en la interfaz gráfica.)

## 5. Instalar Alpine en Macgtw

Arranca la VM con la ISO, entra como `root` (sin contraseña) y ejecuta `setup-alpine`. Los textos exactos pueden variar un poco entre versiones; lo que importa:

| Pregunta | Respuesta |
|---|---|
| Hostname | `macgtw` |
| Interfaz `eth0` | `dhcp` (es la salida NAT; la única con puerta de enlace) |
| Interfaz `eth1` | IP **`192.168.128.254`**, máscara `255.255.255.0`, gateway **`none`** |
| Interfaz `eth2` | IP **`192.168.56.2`** (fija, fuera del rango DHCP), máscara `255.255.255.0`, gateway **`none`** |
| Configuración manual de red | `n` |
| Contraseña de root | la que quieras |
| Servidor SSH | `openssh`; permitir login de root: `yes` (solo hasta terminar la instalación; ver la sección 12) |
| Disco | `sda`, modo `sys` |

Solo `eth0` debe tener puerta de enlace: Macgtw sale a Internet por el NAT, y la red de gestión y la de desarrollo no son rutas de salida. Los paquetes que usa Selene vienen del repositorio `main`; no hace falta habilitar `community`.

Al terminar, apaga la VM, **quita la ISO** y arráncala del disco. Comprueba las tres interfaces:
```sh
ip -br addr        # eth0 con IP del NAT, eth1 192.168.128.254, eth2 192.168.56.2
```

## 6. Copiar e instalar el paquete

Copia `selene-alpine.tar.gz` a Macgtw. Desde el host Windows 10 u 11, que trae un cliente OpenSSH:
```
scp selene-alpine.tar.gz root@192.168.56.2:/root/
```
(Cualquier otro medio sirve: una carpeta compartida temporal, un USB.)

En Macgtw:
```sh
tar -xzf selene-alpine.tar.gz
cd selene
./install.sh
```
El instalador es idempotente y hace, en orden: instala `nftables`, `dnsmasq`, `conntrack-tools` y `su-exec`; crea el usuario `selene` y sus directorios; instala los binarios, los servicios OpenRC y las utilidades; activa el reenvío de paquetes; instala un **esqueleto de firewall de arranque** que bloquea todo lo reenviado hasta que Selene cargue el suyo; genera y **valida** la configuración de `dnsmasq` (solo DHCP) antes de instalarla; deja los servicios en el arranque; y termina con una comprobación del entorno.

Dos cosas que hace y conviene saber:

- **Reemplaza `/etc/nftables.nft`** de Alpine por uno mínimo (el original queda en `/etc/nftables.pre-selene`). El de Alpine bloquea todo lo entrante salvo ICMP, y como un paquete debe ser aceptado por todas las tablas, dejaría a Macgtw sin SSH, sin UI, sin DHCP y sin DNS.
- **No pisa** un `/etc/selene/selene.toml` que ya exista, ni acumula respaldos de `dnsmasq.conf` sin cambios.

La comprobación final debe terminar con `configuración y entorno correctos` y mostrar la dirección de la UI. Si indica `ERROR` (falta una interfaz, la IP de Macgtw, etc.), corrígelo antes de seguir: es exactamente lo que impediría arrancar el servicio.

## 7. Configuración

`/etc/selene/selene.toml` viene con todo comentado: **con las redes por defecto de VirtualBox no hace falta tocar nada**. Los valores por defecto son los de ese entorno (el host administra desde `192.168.56.1`, el DNS del NAT es `10.0.2.3`, la red de desarrollo es `192.168.128.0/24`).

Hay que editarlo en estos casos:

| Situación | Clave |
|---|---|
| La IP del host en la red Solo-anfitrión no es `192.168.56.1` | `[admin] sources = ["192.168.57.1/32"]` |
| Las interfaces no se llaman `eth0`/`eth1`/`eth2` | `[network] uplink_if`, `dev_if`, `mgmt_if` |
| Otra subred para los Macdev | `[network] gateway = "10.77.0.254/24"` y `[dhcp] range_start`, `range_end` |
| Carpeta compartida con el host | `[sync] host_dir = "/mnt/host"` (ver la sección 10) |
| Conservar el registro más de 30 días | `[log] retention_days = 90` |
| Sesiones de terminal sin límite por defecto | `[ssh] terminal_idle_minutes = 0` |
| Cuánto sobrevive una sesión de terminal sin página conectada (pestaña dormida, cambio de página, corte de red); 0 = termina con el canal | `[ssh] terminal_detached_minutes = 240` |

El archivo comentado explica cada clave. Una clave desconocida es un error (un typo en una opción de seguridad no debe pasar en silencio). Después de cambiar la red o el DHCP, vuelve a ejecutar `./install.sh` para regenerar `dnsmasq`, y reinicia los servicios.

Para ver el estado del entorno en cualquier momento: `selened check`.

## 8. Contraseña y arranque

```sh
selene-passwd                 # contraseña de la UI (mínimo 12 caracteres)
rc-service selened start
rc-service dnsmasq start
rc-service selene-web start
rc-status                     # los tres en "started"
```
(Con `./install.sh --start` el instalador ya los arranca.) Los servicios arrancan solos en cada reinicio y se reinician si caen.

Abre `https://192.168.56.2:8443` en el navegador del **host**. El certificado es autofirmado y el navegador avisará; compara la huella con la del log de Macgtw:
```sh
grep sha256= /var/log/messages | tail -1
```

**Sin contraseña.** Si el ecosistema es local y el login te estorba, pon en `selene.toml`:
```toml
[web]
auth = false
```
Selene exige entonces que `admin.sources` sea **una sola IP** (`/32`), solo atiende peticiones cuyo `Host` sea una IP (defensa contra DNS rebinding: una página web cualquiera podría, si no, operar la UI desde tu navegador), y muestra un aviso permanente en todas las páginas. El CSRF se mantiene.

## 9. Tu primer Macdev

1. Crea una VM de desarrollo con **un solo adaptador**: *Red Interna* con el mismo nombre (`eco1-dev`). No le agregues NAT ni Puente: cualquier adaptador extra con salida **se salta a Macgtw** y anula el control.
2. Arráncala. Recibe IP por DHCP (`192.168.128.x`, puerta de enlace `192.168.128.254`) y aparece en **Clientes** como *pendiente*. No tiene salida alguna.
3. Mira el **Registro**: verás qué intenta alcanzar. Pulsa **Permitir** o **Bloquear** en una fila para crear una regla a partir de ese tráfico; la ventana te muestra qué intentos cambiarían de resultado antes de guardar.
4. Para varios clientes, crea una **plantilla** (por ejemplo `web-dev`) con las reglas comunes y asígnala. Una regla del cliente gana a la de la plantilla; a igual nivel, gana el bloqueo; sin reglas, se bloquea.
5. Pulsa **Habilitar**. El interruptor es independiente de las reglas: **Deshabilitar** corta sus conexiones al instante sin borrarlas.

Para entrar a la VM desde la UI, en *Clientes, Conectar por SSH*: instala en el Macdev la clave pública que muestra la página (en `~/.ssh/authorized_keys` del usuario) y confirma la huella la primera vez. Desde ahí tienes terminal, archivos (subir y bajar archivos y directorios) y *Puertos publicados* para ver desde el host una web en desarrollo.

## 10. Carpeta compartida con el host (opcional)

Sirve para sincronizar directorios entre un Macdev y una carpeta del host. No hacen falta los guest additions completos: el kernel de Alpine ya trae el driver.

1. En VirtualBox, *Configuración de Macgtw, Carpetas compartidas*: agrega la carpeta del host con un nombre (por ejemplo `selene`), lectura y escritura. **Usa una carpeta dedicada**: lo que montes queda al alcance de Selene y de cualquiera que comprometa a Macgtw. Reinicia la VM.
2. En Macgtw:
   ```sh
   echo vboxsf >> /etc/modules
   mkdir -p /mnt/host
   echo "selene /mnt/host vboxsf defaults,nofail,uid=$(id -u selene),gid=$(id -g selene) 0 0" >> /etc/fstab
   mount /mnt/host
   ```
   El `uid`/`gid` son obligatorios (el servicio corre como `selene`) y el driver los exige numéricos.
3. En `selene.toml`: `[sync] host_dir = "/mnt/host"`. Reinicia con `rc-service selene-web restart`.

Un host Windows no distingue mayúsculas y tiene nombres reservados (`CON`, `NUL`, `a:b`...): con `strict_names = true` (el valor por defecto) Selene los descarta o renombra y los lista en la vista previa. Si el host pasa a ser Linux, pon `strict_names = false`.

## 11. Varios ecosistemas

Cada ecosistema es una VM Macgtw independiente. La forma cómoda es instalar una vez y **clonar**:

1. En el Macgtw ya instalado y configurado, que será la plantilla: `selene-limpiar-para-clonar`. Borra los clientes, reglas, la contraseña, la clave SSH, el certificado, los leases y las claves de host de sshd; conserva binarios, servicios y `selene.toml`.
2. `poweroff`.
3. En VirtualBox, clona la VM marcando **Generar nuevas direcciones MAC** de todos los adaptadores.
4. En cada clon:
   - Cambia el nombre de la **Red Interna** del adaptador 2 (`eco2-dev`, ...), y usa un adaptador **Solo-anfitrión distinto** si quieres separar la administración (el host recibirá otra IP, por ejemplo `192.168.57.1`).
   - Edita `/etc/hostname` y la IP de `eth2` en `/etc/network/interfaces` (por ejemplo `192.168.57.2`); si cambió la IP del host, ajusta `admin.sources`.
   - `selene-passwd` y arranca los servicios.

La subred `192.168.128.0/24` **puede repetirse** en todos los ecosistemas: cada Red Interna es independiente.

## 12. Operación

| Qué | Cómo |
|---|---|
| Estado de los servicios | `rc-status`; `rc-service selened status` |
| Comprobar el entorno | `selened check` |
| Logs | `grep -E "selened\|selene-web\|dnsmasq" /var/log/messages` |
| CLI | `selenectl clients`, `selenectl events 50`, `selenectl state 1 disabled` |
| Cambiar la contraseña | `selene-passwd` (cierra las sesiones abiertas) |
| Actualizar | generar el paquete nuevo, copiarlo, `./install.sh --start` (conserva configuración y datos) |
| Respaldar | `selene-backup [archivo]` |
| Restaurar | `selene-restore archivo.tar.gz` |

**Usa siempre `selenectl` y `selene-passwd`, no `selened ctl` ni `selene-web set-password` como root:** esos corren como el usuario `selene` para no dejar archivos de la base con dueño root, que el servicio ya no podría abrir.

**Respaldos.** `selene-backup` guarda en un `.tar.gz` (con permisos `0600`) una instantánea consistente de la base (segura con los servicios en marcha), la configuración, la clave SSH de Selene y el certificado. Contiene secretos: la clave con la que Selene entra a los clientes y el hash de la contraseña. Cópialo **fuera de la VM**. `selene-restore` valida que el archivo sea un respaldo (solo admite entradas conocidas y rechaza rutas absolutas o con `..`), guarda primero un respaldo de lo actual en `/root`, y reinicia los servicios. Un respaldo semanal automático conservando los 8 últimos:
```sh
cat > /etc/periodic/weekly/selene-respaldo <<'EOF'
#!/bin/sh
D=/root/respaldos
mkdir -p "$D" && chmod 700 "$D"
/usr/local/sbin/selene-backup "$D/selene-$(date +%Y%m%d-%H%M%S).tar.gz" >/dev/null && ls -1t "$D"/selene-*.tar.gz | tail -n +9 | xargs -r rm -f
EOF
chmod +x /etc/periodic/weekly/selene-respaldo
```
(`crond` ya está activo en Alpine.)

**Seguridad del propio Macgtw.**
- Una vez instalado, restringe el SSH de root a claves: en `/etc/ssh/sshd_config` pon `PermitRootLogin prohibit-password`, instala tu clave pública en `/root/.ssh/authorized_keys` y `rc-service sshd restart`. El firewall de Selene ya limita el SSH a `admin.sources` por la red de gestión.
- Mantén Alpine actualizado (`apk upgrade`), pero **no recargues el servicio `nftables`** con Selene en marcha: Selene vuelve a cargar su firewall sola en pocos segundos, pero hasta entonces los clientes quedan sin salida.
- Los logs de Alpine (`/var/log/messages`) no rotan solos; el volumen de Selene es bajo, pero conviene vigilarlos.

## 13. Qué protege y qué no

Protege: todo lo que un Macdev intenta enviar **fuera de su red aislada** (al host, a la red local o a Internet) pasa por Macgtw y se bloquea por defecto; el DNS está en Macgtw, así que no se puede esquivar con otro resolvedor; las reglas por dominio y por IP son por cliente o por plantilla; el host ve a Macgtw como un único proceso con NAT.

No protege: el tráfico **entre Macdev del mismo ecosistema** es libre (es un segmento de red compartido); un Macdev con root podría suplantar la IP de otro; IPv6 está bloqueado por completo, no filtrado; y no hay inspección de contenido (un dominio permitido está permitido para todo lo que corra en esa VM). Son decisiones de diseño para VMs de desarrollo contenidas en distintos grados, no una jaula para código hostil.

## 14. Solución de problemas

| Síntoma | Causa probable y qué hacer |
|---|---|
| El instalador aborta | Lee el último mensaje: suele ser un paquete que no se pudo bajar (¿la VM tiene salida por `eth0`?). Es idempotente: corrige y vuelve a ejecutarlo. |
| `selened check` dice que falta una interfaz | El orden de los adaptadores de VirtualBox no es el esperado, o las interfaces tienen otro nombre: ajusta `[network]` en `selene.toml`. |
| `la interfaz eth1 no tiene la IP de Macgtw` | Falta la IP fija: `selened gen interfaces >> /etc/network/interfaces`, y `ifup eth1`. |
| Un Macdev no recibe IP | El nombre de la Red Interna no coincide (distingue mayúsculas), o `dnsmasq` no corre (`rc-service dnsmasq status`). |
| No abre la UI desde el host | La IP del host en la red Solo-anfitrión no está en `admin.sources`; o `rc-service selene-web status`; o el puerto no está en `admin.tcp`. |
| El navegador muestra "Host no permitido" | Con `web.auth = false` solo se atiende por IP: entra por `https://192.168.56.2:8443`, no por un nombre. |
| El Macdev resuelve todo como NXDOMAIN | Está pendiente o deshabilitado, o no hay regla que lo permita (por diseño). Míralo en el Registro. |
| `example.com` falla pero otros dominios no | Mira primero el DNS aguas arriba: `dig @10.0.2.3 example.com` desde Macgtw. Selene reenvía lo que recibe. |
| Tras cambiar `selene.toml` algo no arranca | `selened check` y el log: una clave desconocida o un valor inválido se rechaza con un mensaje. |
| "Guardado, pero NO se pudo aplicar al firewall" | `selened` no está corriendo: `rc-service selened status` y el log. |

## 15. Lista de verificación

Después de instalar, desde Macgtw:
```sh
selened check                                  # "configuración y entorno correctos"
rc-status | grep -E "selened|selene-web|dnsmasq"   # los tres started
nft list chain inet selene dev_out | head -3   # el firewall de Selene está cargado
selenectl clients                              # vacío al principio
```
Y en el flujo completo: un Macdev nuevo aparece como *pendiente*; no sale a ningún lado hasta que lo habilitas; tras habilitarlo con una regla `permitir` para un dominio, ese dominio resuelve y los demás no; **Deshabilitar** lo vuelve a aislar al instante; y reiniciar Macgtw deja todo funcionando sin intervención.

## 16. Si modificas el instalador

`deploy/test/probar-instalacion-limpia.sh` construye el paquete y lo prueba en un Alpine limpio con Docker: instalación, segunda corrida, permisos, respaldo y restauración (incluidos archivos hostiles) y limpieza para clonar. Termina con error si algo falla. Requiere `docker` y `python3`.

## 17. Desinstalar

Macgtw es una VM: se borra la VM. No toca el host más allá de la Carpeta Compartida que tú hayas agregado.
