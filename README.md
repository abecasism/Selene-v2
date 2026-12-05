# Selene

Control de red para VMs de desarrollo. Una VM gateway (`Macgtw`, Alpine Linux) es la única salida de las VMs de desarrollo (`Macdev`): reparte IPs por DHCP, bloquea todo por defecto, registra lo que cada VM intenta alcanzar y deja decidir, desde una interfaz web, qué dominios e IPs permitir por cliente o por plantilla. Además ofrece terminal SSH, navegador de archivos (SFTP, con subida y bajada de directorios) y sincronización de directorios entre un cliente y otro, o entre un cliente y el host.

- **Instalarlo en un entorno real:** [docs/INSTALACION.md](docs/INSTALACION.md)
- **Cómo está diseñado y por qué:** [ARCHITECTURE.md](ARCHITECTURE.md)

## Componentes

| Binario | Función |
|---|---|
| `selened` | Plano de datos de Macgtw: firewall nftables, DNS con política, registro de conexiones y de consultas. Corre sin root, solo con las capacidades de red. |
| `selene-web` | Interfaz web (HTTPS), terminal SSH, archivos, sincronización. Sin capacidades de red. |

## Desarrollo

```sh
go vet ./... && go test -race ./...      # pruebas unitarias y de integración
deploy/build.sh                          # genera dist/selene-alpine.tar.gz
deploy/test/probar-instalacion-limpia.sh # prueba el instalador en un Alpine limpio (Docker)
```

Las pruebas que usan un nftables o un dnsmasq reales se activan con `SELENE_NFT_SSH=<host>` y `SELENE_DNSMASQ_SSH=<host>` (un host Alpine alcanzable por SSH).

## Estructura

```
cmd/selened, cmd/selene-web   binarios
internal/policy               motor de reglas (permitir/bloquear, cliente sobre plantilla)
internal/fw                   generación y aplicación de reglas nftables
internal/dnsd                 resolvedor DNS con política
internal/daemon               unión de los componentes de selened
internal/store                SQLite (clientes, reglas, eventos, trabajos)
internal/web                  interfaz web
internal/sshx, internal/syncer  SSH/SFTP y sincronización
deploy/                       instalador, servicios OpenRC, utilidades y pruebas de instalación
docs/                         guías
```
