# Selene y Macgtw: arquitectura

Estado: propuesta v1 (2026-11-25). Host actual: Windows con VirtualBox. Diseño agnóstico del hipervisor siempre que sea posible.

## 1. Objetivo

Un ecosistema aislado y pequeño de VMs de desarrollo (`Macdev_N`) que solo pueden salir al exterior a través de una VM gateway (`Macgtw`) con default-deny, visibilidad total de lo que cada VM intenta alcanzar, y reglas por cliente o por plantilla. `Selene` es la aplicación de control que corre dentro de `Macgtw`.

Cada ecosistema tiene su propio `Macgtw`, su propia red interna y su propia red de gestión. Un solo administrador.

## 2. Topología (VirtualBox)

```
 Internet / LAN
      |
   [Host Windows]
      |  NIC1: NAT (salida)            NIC3: Host-Only (gestión, una por ecosistema)
      |                                  |
   +--+----------------------------------+--+
   |                 Macgtw                 |   Selene UI (HTTPS) solo en NIC3
   +------------------+---------------------+
                      | NIC2: Internal Network "eco1-dev" (sin host, sin DHCP de VirtualBox)
          +-----------+-----------+
       Macdev_1    Macdev_2     ...
```

- **NIC1 (uplink), NAT.** Se mantiene NAT. Macgtw no queda expuesta a la LAN y funciona igual con Wi-Fi o VPN en Windows. Bridged solo agregaría exposición.
- **NIC2 (desarrollo), Internal Network** con nombre único por ecosistema. VirtualBox no conecta el host a ella, así que Macgtw es el único camino.
- **NIC3 (gestión), Host-Only**, una red por ecosistema (no compartir entre Macgtw distintos, para que no se vean entre sí). Aquí viven la UI de Selene y los puertos publicados (sección 6). Los Macdev no están en esta red.
- Macgtw tiene `ip_forward` y NAT (masquerade) solo hacia NIC1. Nunca se reenvía tráfico entre NIC2 y NIC3 salvo los puertos publicados.

### Reglas fijas de Macgtw (no editables desde la UI)

- Siempre bloqueado hacia NIC1: `10.0.2.2` (en NAT de VirtualBox es el loopback del host), `10.0.2.3` (DNS proxy de VirtualBox, solo para uso de Macgtw), rangos RFC1918, link-local y multicast, salvo regla explícita por IP/CIDR.
- **El comodín `**` significa "Internet pública"**, no incluye host ni LAN. Para permitirlos hay que escribir la IP o CIDR de forma explícita. (Decisión propuesta, pendiente de confirmar.)

### Límite conocido de VirtualBox

Una Internal Network es un segmento L2 compartido: los Macdev del mismo ecosistema se ven entre sí y pueden suplantar IPs o MAC sin pasar por Macgtw. **Decisión: se acepta.** El control se centra en todo lo que sale de la red aislada (host, LAN, Internet). El tráfico entre Macdev no se filtra ni se registra. Consecuencia a tener presente: un Macdev podría usar la IP de otro para salir, y las reglas se aplicarían a la IP suplantada. La ligadura IP/MAC en nftables lo mitiga parcialmente. El "modo aislado" por Macdev (una red y una NIC por VM, enlaces /30) queda fuera del alcance inicial.

## 3. Capas de control

1. **nftables, default-deny por IP de cliente.** IP ligada a MAC del lease. Barrera dura.
2. **DNS propio de Selene (el "proxy" de dominios).** Los Macdev solo pueden hablar DNS con Macgtw. Dominio permitido: se resuelve e inserta `(IP_cliente . IP_destino)` en un set con timeout (TTL + margen). Dominio no permitido: NXDOMAIN y registro. Funciona para cualquier protocolo.
3. **Verificación de SNI en 80/443 (fase 3).** Proxy transparente que lee el ClientHello sin descifrar. Cierra el hueco de IPs compartidas por CDN. Contra ECH: quitar parámetros `ech` de registros HTTPS/SVCB en las respuestas DNS.
4. **Registro:** consultas DNS, conntrack/NFLOG (conexiones nuevas y drops) y SNI, por cliente.

### Del tráfico a la regla (funcionalidad central de la UI)

El registro es una sola vista con filtro por cliente, resultado (`permitido` o `bloqueado`), dominio/IP y rango de tiempo. Cada fila tiene un resultado y la regla que lo decidió (o "default-deny" si no hubo ninguna). Desde cualquier fila:

- **Bloqueado:** botón "Permitir", que abre un formulario de regla precargado (acción `allow`, patrón = dominio o IP de la fila, destino de la regla = cliente o plantilla, comodín opcional como `*.google.com`).
- **Permitido:** botón "Bloquear", que crea una regla `block` equivalente.
- Si la fila se explica por una regla existente, se muestra con enlace y se ofrece editarla en vez de duplicarla.
- Antes de guardar, la UI muestra el efecto (qué otros eventos recientes cambiarían de resultado) y recuerda la precedencia: una regla en el cliente gana a la de la plantilla.
- Las conexiones ya establecidas se cortan al guardar una regla `block` (limpieza de conntrack).

Ejemplo: `Macdev_1` consulta `www.google.com`. Se registra como bloqueado (default-deny). Se pulsa "Permitir", se elige la plantilla "web-dev", se guarda, y la siguiente consulta pasa.

Sin interceptación TLS (MITM) por defecto.

### Modelo de políticas

- Entidades: `clients` (MAC, IP, hostname, estado `pendiente|habilitado|deshabilitado`, plantillas), `templates`, `rules` (dueño cliente o plantilla, `allow|block`, tipo dominio|IP|CIDR, puerto/protocolo opcionales, comentario), `events`, `published_ports`, `sync_jobs`.
- Sintaxis de dominios: `github.com` exacto, `*.github.com` subdominios, `**` todo (Internet pública).
- Evaluación: reglas del cliente (si alguna block, bloquea; si no, si alguna allow, permite); si ninguna coincide, igual con las plantillas; si tampoco, bloquea. Entre plantillas del mismo nivel, block gana.
- Guardar aplica una transacción atómica de nftables. Habilitar/deshabilitar es un interruptor aparte. Deshabilitar también borra las entradas de conntrack del cliente.
- Limitación: con `**` allow más block de dominio, el bloqueo es efectivo por DNS (y SNI en fase 3). Una IP usada directamente sin resolver solo la frena una regla por IP.

## 4. Sistema operativo de Macgtw

Alpine Linux. Root de solo lectura (diskless o similar) y **un segundo disco virtual pequeño para `/var/lib/selene`** (SQLite, claves SSH, logs). Así Macgtw se reconstruye desde una imagen y los datos se conservan. Sin sshd en NIC2. Paquete `virtualbox-guest-additions` solo para carpetas compartidas.

Entregable de build: script que genera la imagen (OVA/VDI) con Alpine y el binario de Selene, más un asistente de primer arranque (nombre del ecosistema, subred, IP de gestión).

## 5. Stack de Selene

- **Go**, binario estático, SQLite sin CGO (`modernc`), UI renderizada en servidor (htmx o Alpine.js) y `xterm.js` para la terminal.
- Librerías: `google/nftables`, `miekg/dns`, `x/crypto/ssh`, `pkg/sftp`.
- **Dos procesos:** `selened` (plano de datos: DNS, nftables, logs; capabilities `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`; sin red web) y `selene-web` (UI, SSH/SFTP, sync; sin privilegios). Comunicación por socket unix.
- DHCP: dnsmasq solo como DHCP (`port=0`) con `dhcp-script` que notifica a Selene. Escucha solo en NIC2.
- Autenticación: un administrador, contraseña con argon2 (más TOTP opcional), HTTPS con certificado propio, escucha solo en NIC3 y con nftables restringido a la IP del host en esa red.

## 6. Servicios adicionales

### Acceso desde el host a los Macdev (previsualizar una web en desarrollo)

Se elimina la necesidad de "VM con escritorio solo para entrar por SSH".

- **Puertos publicados** (equivalente a `docker run -p`): en la UI se define "Macdev_1:3000 publicado en Macgtw(NIC3):8080", con protocolo TCP o UDP y un interruptor de activo/inactivo. Selene crea un DNAT en nftables aceptado solo desde la IP del host en NIC3. El navegador del host abre `http://<IP-gestión-Macgtw>:8080`. Si el Macdev cambia de IP, la publicación sigue al cliente (se liga a la MAC, no a la IP).
- Los Macdev no pueden iniciar conexiones hacia NIC3.
- Terminal web SSH y navegador SFTP desde la UI (claves en Macgtw, host keys fijadas, sin agent forwarding).

### Sincronización de directorios

- Sentido origen a destino con borrado en destino: `rsync -a --delete` orquestado por Selene.
- Cliente a cliente: vía Macgtw. Cliente a host: mediante una **Carpeta Compartida de VirtualBox dedicada** (un solo directorio de intercambio, definido por el administrador desde el host, montado con `vboxsf`). virtiofs no aplica a VirtualBox.
- Límites con host Windows: no hay permisos ni propietarios Unix y los symlinks son limitados (usar `--no-perms --no-owner --no-group` en ese sentido). Los archivos que llegan al host desde un Macdev son **no confiables**.
- Seguridad: `--dry-run` obligatorio en la primera ejecución, rechazo de origen vacío o ruta raíz, y rsync ejecutado en sandbox (usuario dedicado y bubblewrap/namespaces) porque habla con una VM potencialmente comprometida.

## 7. Hipervisor y respaldos

- **Se mantiene VirtualBox**: con host Windows es lo razonable. QEMU en Windows es poco práctico (aceleración y red limitadas, sin buen gestor). El diseño no depende de VirtualBox: si el host pasa a Debian/Manjaro se puede seguir con VirtualBox o migrar a libvirt/KVM, y solo cambia la capa de redes (bridge aislado en lugar de Internal Network, nwfilter, virtiofs).
- **Respaldos:**
  - Macgtw: la imagen es reproducible. Respaldar el disco de datos y la exportación JSON de configuración (a implementar en Selene).
  - Macdev: snapshots de VirtualBox para puntos de retorno, `VBoxManage export` (OVA) para respaldos completos, y el sync de Selene para los datos de trabajo.

## 8. Fases

1. Macgtw base: imagen Alpine, DHCP, registro de clientes, nftables default-deny, habilitar/deshabilitar, log de conexiones.
2. DNS con política, sets dinámicos, plantillas y reglas por IP/dominio.
3. Puertos publicados y terminal SSH/SFTP.
4. Sincronización de directorios.
5. Verificación de SNI en 80/443.
6. Exportación de configuración. (El modo aislado por Macdev queda fuera de alcance.)

La vista de registro con creación de reglas desde el tráfico entra desde la fase 2, junto con el DNS con política, porque es la forma principal de administrar reglas.

## 9. Pendientes de decisión

- Resuelto: `**` excluye host y LAN (sección 2).
- Resuelto: no hay modo aislado por Macdev, se acepta tráfico libre entre Macdev.
- Resuelto: subred por defecto de la red de desarrollo `192.168.128.0/24` con Macgtw en `.254` (tercer octeto poco habitual en routers y VPNs, para evitar solapamientos). Se puede repetir en todos los ecosistemas, ya que cada red es independiente. Configurable en el asistente de primer arranque.

## 10. Configuración posterior a la instalación

Todo lo que depende del entorno real vive en `/etc/selene/selene.toml` (ejemplo comentado en `deploy/alpine/selene.toml`). Cada clave tiene un valor por defecto pensado para VirtualBox con redes por defecto, así que solo se escribe lo que difiere. Las claves desconocidas son un error (un typo en una configuración de seguridad no debe pasar en silencio).

| Clave | Por defecto | Notas |
|---|---|---|
| `network.dev_if / uplink_if / mgmt_if` | `eth1 / eth0 / eth2` | |
| `network.gateway` | `192.168.128.254/24` | IP de Macgtw con prefijo en la red de desarrollo |
| `dhcp.range_start / range_end / lease` | `.1` / `.200` / `12h` | no puede incluir la IP de Macgtw |
| `admin.sources` | `["192.168.56.1/32"]` | solo el host (Host-Only de VirtualBox). Mínimo /16 |
| `admin.tcp` | `[22, 8443]` | puertos de Macgtw abiertos a `admin.sources`; no se pueden publicar |
| `dns.upstream` | `["10.0.2.3:53"]` | DNS del NAT de VirtualBox |
| `log.retention_days` | `30` | purga de eventos |

`selened gen dnsmasq` genera la configuración de dnsmasq desde el mismo archivo, para no duplicar datos.

## 11. Estado de implementación

Hecho y probado en laboratorio: motor de políticas, SQLite, DNS con política, firewall nftables (default-deny, sets dinámicos, revocación al endurecer), registro de DNS y de conexiones (NFLOG, con dominio correlacionado), puertos publicados, configuración por archivo, CLI `selened ctl`, UI web y acceso SSH/SFTP.

**UI web** (`selene-web`): HTML renderizado en el servidor (html/template embebido) con htmx solo para el registro en vivo y el panel "regla desde esta fila". Un único administrador con contraseña (argon2id), sesión en cookie firmada (HttpOnly, Secure, SameSite=Strict), token CSRF, verificación de origen, límite de intentos de login, CSP sin scripts ni estilos inline y HTTPS con certificado autofirmado generado en el primer arranque. Páginas: clientes (habilitar/deshabilitar, plantillas, reglas), registro (filtros, creación de regla desde una fila con vista previa del efecto), plantillas, puertos publicados, y acceso SSH.

**Acceso SSH y SFTP** (`internal/sshx`, páginas `ssh`, `terminal`, `files`):
- Selene tiene su propia clave ed25519 en `ssh.dir`; la UI muestra la pública para instalarla en el cliente. La contraseña es opcional, solo autentica y no se guarda (la confirmación de huella la retiene unos minutos en memoria, nunca en el HTML).
- El destino es siempre la IP registrada del cliente: nunca un host tomado del formulario.
- Clave del host fijada en la primera conexión (TOFU) con confirmación explícita de la huella, mostrando el comando exacto para comprobarla en el cliente. Se prefiere ed25519 para que la huella corresponda al archivo indicado. Si la clave cambia se rechaza sin ofrecer "confiar"; solo se acepta una distinta tras una acción explícita de "olvidar".
- Una conexión SSH por cliente compartida entre terminal y archivos; se cierra por inactividad (`ssh.idle_minutes`, 15 por defecto, `0` = nunca) salvo mientras haya un terminal abierto.
- **Límite de inactividad del terminal**: `ssh.terminal_idle_minutes` (30 por defecto; `0` = las sesiones nacen sin límite). "Inactividad" es no teclear **y** que el programa no imprima nada: un build o un entrenamiento que va escribiendo logs no cuenta como inactivo, y teclear en un programa mudo (un prompt de contraseña) reinicia el plazo. En la página del terminal hay una casilla "Sin límite de inactividad en esta sesión" que se puede marcar o quitar **con la sesión abierta** (mensaje `keepalive` por el websocket); con la configuración en `0` y la casilla quitada rige un respaldo de 30 min. Verificado en un navegador real con el límite en 1 min: un proceso silencioso se corta; con la casilla marcada, o con salida continua, sobrevive. El límite es una cautela por defecto, no un requisito: las VMs son de desarrollo y se contienen en distintos grados. **La sesión ya no depende de la página**: ver «Sesiones reenganchables» más abajo. Con `terminal_detached_minutes = 0` vuelve el comportamiento anterior (cerrar la pestaña termina la sesión y los procesos reciben SIGHUP; para trabajos largos, `tmux`, `screen` o `nohup`).
- Terminal: xterm.js (incluido en el binario) sobre websocket, con comprobación estricta de `Origin`. Es la única página con la CSP relajada (solo estilos, porque xterm inserta una hoja de estilos), con scripts siempre restringidos a `self`. La página es una sola barra compacta (cliente, usuario@destino, estado, interruptor de inactividad, ayuda desplegable, accesos) y el terminal ocupa todo el resto de la ventana, sin desplazamiento propio de la página y reajustándose al cambiar el tamaño (verificado midiendo la geometría en un navegador real). Conectar no deja un aviso encima: la barra ya dice a dónde se conectó.
- **Sesiones reenganchables** (`internal/web/termsess.go`): el shell vive en el servidor y no en el websocket. Si la página se desconecta (Edge y Chromium cierran los websockets de las pestañas que duermen o congelan: lo reproduce `Page.setWebLifecycleState frozen` y Chromium lo registra como «Page entered Back-Forward Cache»; también un cambio de página, una recarga o un corte de red) la sesión sigue viva `ssh.terminal_detached_minutes` (240 por defecto, 0 = termina con el canal) guardando los últimos 256 KB de salida, y al volver se reengancha y se le reenvía esa salida. Cada pestaña genera un identificador (`sessionStorage`), así que recargar o volver desde Archivos reengancha la misma sesión y una pestaña nueva abre otra; una pestaña duplicada comparte el identificador y desplaza a la otra («sesión abierta en otra pestaña»). Reglas: el reloj de inactividad solo corre con página conectada y vuelve a cero al reengancharse; sin página manda el plazo de gracia, que no cambia con la casilla «Sin límite»; los terminales de un cliente son las casillas 1 a 8 (la pestaña nueva toma la menor libre, se muestra en la barra como «Terminal N» y no hay más de 8 por cliente); sin identificador (o inválido) la sesión es efímera como antes; si la sesión ya no existe (terminó, venció, se reinició Selene o se perdió la conexión SSH) se abre una nueva y la página lo avisa en amarillo. La página reconecta sola (hasta 6 intentos con espera creciente) cuando el corte es del canal; con otros motivos (inactividad, `exit`, SSH, otra pestaña) muestra el motivo y espera el botón. El menú **Sesiones** de la barra lista los terminales del cliente (abierto hace, última actividad, con pestaña o cuánto falta para que venza) y permite **Retomar** uno (la pestaña adopta su identificador, desplazando a la que lo tuviera) o **Cerrarlo** (`GET /clients/{id}/terminal/sessions`, `POST …/sessions/{n}/close` con CSRF): así una pestaña cerrada por descuido no deja un terminal inalcanzable ocupando una casilla. Una sesión sin página conectada mantiene abierta la conexión SSH compartida con el cliente. Verificado en Chromium real: cambiar a Archivos y volver, recargar y congelar la pestaña 12 s conservan la sesión y los datos que llegaron mientras tanto.
- **Cierre explicado**: el servidor cierra el websocket con un motivo (`idle`, `exit`, `ssh` conexión con el cliente perdida, `ping` el canal no respondió) y manda un latido `hb` cada 30 s. La página muestra el motivo en rojo en la barra, un aviso en el terminal, `⚠` en el título de la pestaña y destaca el botón Reconectar; si pasan 100 s sin recibir nada, lo da por muerto aunque el sistema no haya avisado (suspensión, corte de red). Un reconectar sin conexión SSH viva dice que hay que volver a conectar desde «Conexión».
- Archivos SFTP: listar (enlaces a directorio navegables), descargar (`attachment`, `nosniff`), subir sin bufferizar (token CSRF como primera parte del multipart, nombre reducido a su último componente, no sobrescribe sin permiso, descarta el archivo parcial si falla, límite `web.max_upload_mb`), crear directorios y eliminar archivos y directorios (una carpeta con contenido se borra completa solo con el aviso explícito de la página, `recursive=1`; los enlaces simbólicos se borran como enlace y nunca se siguen).
- **Subir varios archivos o un directorio entero** (el navegador envía la ruta relativa de cada archivo): se validan componente por componente (un `..`, una ruta absoluta, un componente vacío o `.` invalida el nombre entero: no se intenta "arreglarlo"), se crean las carpetas intermedias y un archivo que falla no detiene a los demás; hay resumen final (subidos, ya existentes, errores), tope de archivos por subida y límite de tamaño total (`web.max_upload_mb`), y el navegador bloquea el envío si lo supera. Nota técnica: `mime/multipart` aplica `filepath.Base` a `Part.FileName()`, lo que aplanaría la estructura, así que el nombre se lee sin procesar de `Content-Disposition`. Los directorios vacíos no se transmiten.
- **Descargar un directorio como zip** (`/files/zip`): en streaming, reutilizando el motor de sincronización (no sigue enlaces simbólicos, descarta nombres hostiles, tope de profundidad y de cantidad). Antes de enviar mide el árbol y rechaza con 413 si supera `web.max_zip_mb`. Lo que no se pueda incluir queda listado en un archivo dentro del zip. Como el zip se descargará en un host Windows y un cliente comprometido puede llamar a un archivo `..\..\evil.exe` (válido en Linux), los nombres no portables (barra invertida, `:`, nombres de dispositivo, terminados en punto o espacio, colisiones sin distinguir mayúsculas) se **renombran** (`_`, `~2`) y se anotan en vez de descartarse, porque `reporte: final.txt` es legítimo. Si la lectura falla a mitad de un archivo se corta la conexión: un zip truncado no debe parecer válido.

Verificado con un navegador real (Chromium por CDP) contra el Debian del laboratorio: login, htmx, CSP sin violaciones, huella mostrada igual a la real, comando ejecutado en el terminal, subida, descarga idéntica y borrado. Bugs que solo el navegador o la revisión mostraron: `Referrer-Policy: no-referrer` hace que los navegadores manden `Origin: null` en los POST (rompía el login), un `hx-target` heredado que destruía el formulario de la vista previa, un choque de nombres de campo (`Pending`) que mostraba datos internos en el menú, y una instrucción de verificación de huella que apuntaba a un archivo de otro tipo de clave que el realmente negociado.

**Sincronización de directorios** (`internal/syncer`, páginas `sync`, `syncjob`, `syncrun`):
- Origen a destino: lo nuevo o modificado se copia y lo que no existe en el origen se borra del destino. Entre dos directorios de un mismo cliente, o entre un cliente y la carpeta compartida con el host, en cualquier sentido (al menos un extremo debe ser un cliente; no se admite host a host).
- Motor propio en Go sobre SFTP, sin rsync: no hace falta instalar nada en los clientes ni interpretar la salida de un programa que habla con una VM potencialmente comprometida. El lado host es un `os.Root` confinado a `sync.host_dir`: ni `..` ni un enlace simbólico pueden sacar una operación de la carpeta compartida.
- Siempre vista previa (no modifica nada) y se ejecuta **exactamente ese plan**: al ejecutar se recalcula y, si el digest difiere, se muestra el plan nuevo y se pide revisarlo. El token de la vista previa es de un solo uso y está atado al trabajo.
- Salvaguardas: el origen es la fuente de verdad (como `robocopy /MIR`), así que no hay casilla ni palabra de confirmación: la vista previa es el único paso previo, y avisa en rojo si el origen está vacío o se borraría la mitad o más del destino; un directorio del origen ilegible nunca provoca borrados dentro de él; un origen raíz ilegible aborta; no se sincronizan enlaces simbólicos ni archivos especiales (se informan); nombres hostiles del origen (`..`, con `/`, byte nulo) se descartan; con `sync.strict_names` (host Windows) también se descartan nombres inválidos en Windows (`CON`, `a:b`, terminados en punto o espacio) y las colisiones por mayúsculas, y se trata el destino sin distinguir mayúsculas.
- Copias atómicas: a un temporal en el mismo directorio y rename; si falla o se cancela no queda archivo parcial ni se pierde la versión anterior. Se verifica el tamaño copiado contra el planificado. Se conservan fechas (tolerancia de 2 s por la resolución de SFTP) y, solo entre sistemas Unix, los permisos.
- Exclusiones por nombre o patrón (`node_modules`, `*.log`): no se copian ni se borran del destino.
- Ejecución en segundo plano con progreso en bytes (también dentro de un archivo grande), cancelación, historial en la base y limpieza de ejecuciones huérfanas tras un reinicio. Mientras corre, la conexión SSH del cliente se marca en uso.
- El directorio de destino debe existir: crearlo es una decisión explícita y un destino mal escrito no se crea en silencio.
- **Carpeta compartida de VirtualBox**: `sync.host_dir` apunta a una Carpeta Compartida montada en Macgtw. No hacen falta los guest additions completos: el kernel `linux-lts` de Alpine ya trae los drivers `vboxguest` y `vboxsf` (verificado en el laboratorio, cargan sin instalar nada). Pasos: en VirtualBox, Configuración de Macgtw, Carpetas compartidas, agregar la carpeta del host con un nombre (por ejemplo `selene`) y lectura y escritura; en Macgtw, `echo vboxsf >> /etc/modules`, `mkdir -p /mnt/host`, `mount -t vboxsf -o uid=$(id -u selene),gid=$(id -g selene) selene /mnt/host` y, para que persista, `echo "selene /mnt/host vboxsf defaults,nofail,uid=$(id -u selene),gid=$(id -g selene) 0 0" >> /etc/fstab`. El `uid`/`gid` es obligatorio: el servicio corre como el usuario `selene` y sin él no podría escribir en la carpeta (el driver los exige numéricos, por eso el `$(id -u selene)`). Dar a Macgtw una carpeta **dedicada**: lo que se monte queda al alcance de Selene, y de cualquiera que comprometa a Macgtw. **Verificado con una Carpeta Compartida real de VirtualBox sobre un host Windows** (Macgtw la monta con los pasos anteriores; ver abajo lo que se comprobó). Si vboxsf diera problemas, la alternativa es tratar al host como un extremo SFTP (OpenSSH Server de Windows), que reutiliza el mismo motor.

**Servicios y despliegue en Alpine** (`deploy/`):
- `deploy/build.sh` genera `dist/selene-alpine.tar.gz` (binarios estáticos, scripts de servicio, instalador y `selene.toml` de ejemplo). Se copia a Macgtw, se extrae y se ejecuta `./install.sh` como root (idempotente; `--start` además arranca los servicios; sirve también para actualizar).
- Servicios OpenRC `selened`, `selene-web` y `dnsmasq` (solo DHCP, generado desde `selene.toml` y validado con `dnsmasq --test` antes de instalarlo), con `supervise-daemon` (se reinician solos), logs al syslog por `logger` (en Alpine, `/var/log/messages`) y arranque automático.
- **Sin root**: ambos corren como el usuario `selene` con `no_new_privs`. `selened` conserva solo `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE` y `CAP_NET_RAW` (comprobado en `/proc/<pid>/status`: `CapEff=0x3400`); `selene-web` no tiene ninguna capacidad. Comparten usuario, no se aíslan por uid: lo separa el conjunto de capacidades, y en Alpine `ptrace_scope=1` impide que uno inspeccione al otro. Separarlos en dos usuarios queda como endurecimiento posible. El hook de DHCP corre como `selene` (`dhcp-scriptuser`), no como root, para que SQLite no deje archivos `-wal`/`-shm` con dueño root; por lo mismo, la CLI se usa con `selenectl` y la contraseña con `selene-passwd` (ambos con `su-exec`). `selened check` verifica interfaces, la IP de Macgtw, `nft`, `conntrack` y `ip_forward`, y el servicio no arranca si algo falta.
- **Arranque seguro**: `ip_forward=1` desde el arranque (`/etc/sysctl.d/selene.conf`; `selened` no lo escribe, para no necesitar `CAP_DAC_OVERRIDE`) sería inseguro sin firewall, así que el servicio `nftables` (en el runlevel `boot`, antes de la red) carga `/etc/nftables.d/selene-boot.nft`: un esqueleto con `forward` en `drop`. `selened` lo reemplaza de forma atómica por el firewall completo. **El instalador sustituye `/etc/nftables.nft` de Alpine** (guarda el original en `/etc/nftables.pre-selene`): el de Alpine define una tabla `inet filter` con `input` en `drop` que, como un paquete debe ser aceptado por todas las tablas, bloquearía SSH, la UI, el DHCP y el DNS de Macgtw.
- **Autocuración**: cada 5 s `selened` comprueba que su firewall esté cargado; si alguien recarga el servicio `nftables` (que lo borra), lo vuelve a aplicar sin intervención (lo abierto por el DNS se pierde y vuelve con la siguiente consulta). Al detener `selened` el firewall NO se desmonta: queda la última política (por defecto, todo bloqueado).
- **Utilidades de operación** (`/usr/local/sbin`): `selene-backup` (instantánea consistente de la base con `VACUUM INTO`, más configuración, clave SSH y certificado, en un `.tar.gz` 0600), `selene-restore` (valida con una lista blanca de entradas de primer nivel, independiente del `tar` instalado, porque el de BusyBox "sanea" por su cuenta los nombres con `..` o `/` y solo avisa por stderr; guarda un respaldo de lo actual antes de reemplazar) y `selene-limpiar-para-clonar` (borra la identidad para clonar Macgtw a otro ecosistema). `selened gen interfaces` imprime la estanza de la red de desarrollo. La guía de instalación completa está en `docs/INSTALACION.md`.
- **Prueba de la instalación desde cero**: `deploy/test/probar-instalacion-limpia.sh` (Docker, Alpine limpio). Encontró dos problemas que el laboratorio, con estado acumulado, escondía: `/usr/local/sbin` no existe en un Alpine nuevo, y la validación de rutas de `selene-restore` era ineficaz con el `tar` de BusyBox.
- Probado en el laboratorio: migración desde procesos manuales, reinicio completo de la VM (todo vuelve solo en unos 20 s), actualización con `install.sh --start` y recarga de `nftables`.

**Registro con contadores**: un evento repetido (mismo cliente, origen, dominio, destino, protocolo, puerto, resultado, nivel y regla) es una sola fila con contador, primera y última vez; si cambia el resultado o la regla se abre otra fila, así queda el historial. La retención purga por última vez vista. La migración 5 colapsó las filas existentes del laboratorio (miles de intentos repetidos de `8.8.8.8:53` pasaron a una fila `×653`). La vista previa del efecto de una regla cuenta intentos, no filas.

**Login** (`web.auth`, por defecto `true`): con `false` no se pide contraseña, pensado para un ecosistema local. Sigue habiendo una sesión automática por cookie (HttpOnly, SameSite=Strict) que lleva el token CSRF, y se mantiene la verificación de origen. Como sin contraseña el riesgo real es el DNS rebinding (una página web cualquiera, desde tu navegador, resolviendo su dominio a la IP de Macgtw), solo se atienden peticiones cuyo `Host` sea una IP, `localhost` o un nombre de `web.allowed_hosts`. La configuración se rechaza si `admin.sources` no es una única IP (`/32`), y todas las páginas muestran un aviso permanente. El firewall sigue siendo la barrera: solo `admin.sources` llega al puerto.

**Comprobado sobre vboxsf real (host Windows)**: el host **no distingue mayúsculas** (escribir `archivo.txt` sobrescribe `Archivo.TXT`), por eso con `strict_names` se omite el segundo de dos archivos que solo difieren en mayúsculas y un archivo existente con otra capitalización se actualiza conservando su nombre; `CON`, `nul.txt` y similares se crean sin queja pero en Windows son nombres de dispositivo, y un nombre con espacio final se guarda sin él (`y ` pasa a `y`): se descartan; `:`, `\`, `?`, `<`, `>` los rechaza el propio vboxsf; los permisos se ven siempre como 777 y `chmod` se ignora (no se copian al host); el reemplazo por rename, la creación exclusiva (`O_EXCL`) y las fechas funcionan (la segunda pasada dice "ya coincide"). Probado en ambos sentidos con archivos de hasta 220 MiB (idénticos bit a bit), cancelación a mitad de un archivo sin dejar parciales, nombres con espacios y acentos, y subdirectorios. Las rutas del host son relativas a `sync.host_dir`.

**Pendiente (por orden acordado):**
1. Sincronización periódica (hoy solo manual) y crear el directorio de destino desde la UI.
2. SNI en 80/443, TOTP opcional, y separar `selened` y `selene-web` en dos usuarios si se quiere más aislamiento.
