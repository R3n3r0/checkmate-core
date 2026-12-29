# checkmate con Docker

L'immagine contiene il server con la console, **tutti** i plugin subprocess
(69), ciascuno nel proprio rootfs, e gli strumenti esterni dei plugin che ne
hanno bisogno: nmap per `nmap-scan`, nuclei con i template per
`nuclei-scan`, trivy per `container-scan`, `iac-scan` e `sbom-generate`,
cosign per `image-trust`, Betterleaks (e opengrep, facoltativo) per
`repo-scan`, OWASP ZAP con una JRE per `zap-baseline` (con
`ZAP=1`, il default). I plugin girano nel sandbox
completo (chroot, namespace, `nobody`, seccomp, rlimit, cgroup v2), senza
`PLUGIN_ALLOW_UNSANDBOXED` e senza `--privileged`.

- [Avvio rapido](#avvio-rapido)
- [Cosa c'è nell'immagine](#cosa-cè-nellimmagine)
- [Volumi](#volumi)
- [Variabili d'ambiente](#variabili-dambiente)
- [Privilegi](#privilegi)
- [Postgres e MySQL](#postgres-e-mysql)
- [Template di nuclei e database di trivy](#template-di-nuclei-e-database-di-trivy)
- [Aggiornamento](#aggiornamento)
- [Test dell'immagine](#test-dellimmagine)
- [Problemi frequenti](#problemi-frequenti)

## Avvio rapido

```sh
cp .env.example .env
# in .env: API_TOKEN e ADMIN_TOKEN (openssl rand -hex 32, diversi fra loro)
#          ALLOWED_HOSTS con i nomi con cui si raggiunge il server
docker compose up -d
docker compose ps          # checkmate deve diventare "healthy"
```

La console è su <http://localhost:8080/>; l'API vuole
`Authorization: Bearer $API_TOKEN` (operator) o `$ADMIN_TOKEN` (admin). Di
default la porta è pubblicata solo su `127.0.0.1`: per esporla
`CHECKMATE_BIND=0.0.0.0` in `.env`, meglio dietro un reverse proxy con TLS. Il
server emette `Strict-Transport-Security` solo sulle richieste servite
direttamente in TLS; se il TLS è terminato dal reverse proxy (connessione
all'app in chiaro) l'HSTS va impostato sul proxy.

Per una prova senza configurare nulla:

```sh
CHECKMATE_DEMO=1 docker compose up -d
docker compose exec checkmate cat /data/demo-tokens.env
```

In modalità demo l'entrypoint genera i token mancanti e li salva nel volume.
Non è una configurazione da produzione.

Senza compose, con gli stessi privilegi:

```sh
docker build -t checkmate .
docker run -d --name checkmate -p 127.0.0.1:8080:8080 \
  --env-file .env -v checkmate-data:/data \
  --cap-drop ALL --cap-add SYS_ADMIN --cap-add SYS_CHROOT \
  --cap-add SETUID --cap-add SETGID --cap-add KILL \
  --security-opt no-new-privileges --security-opt apparmor=unconfined \
  --cgroupns=private \
  checkmate
```

## Cosa c'è nell'immagine

Il `Dockerfile` ha quattro stadi:

| Stadio | Base | Cosa fa |
|---|---|---|
| `ui` | `node:22.23.2-alpine` | `npm ci` e `npm run build` di `web/ui` in `web/dist` |
| `build` | `golang:1.26.11-trixie` | `make plugins` (plugin subprocess statici, `CGO_ENABLED=0`, `-trimpath -s -w`) e l'host (`CGO` per SQLite) |
| `tools` | `debian:trixie-20261123-slim` | nmap dalla distribuzione; nuclei e trivy dalle release ufficiali, con lo sha256 dei file di checksum ufficiali fissato negli `ARG`, e la firma sigstore di trivy verificata con cosign (anch'esso con sha256, poi nel rootfs di `image-trust`); Betterleaks con lo sha256 del `checksums.txt` della release e, con `OPENGREP=1`, opengrep con lo sha256 dell'asset; i template di nuclei della release fissata; con `ZAP=1` ZAP e la JRE Temurin 21, con sha256 fissato, senza gli add-on che attaccano (active scan, fuzzer, OAST, AJAX spider, ...); un rootfs per plugin con `scripts/plugin-rootfs.sh` |
| finale | `debian:trixie-20261123-slim` | host, plugin, rootfs, entrypoint. Solo `ca-certificates` in più |

L'immagine finale è Debian slim e non distroless perché l'host è dinamico
(glibc, per SQLite) e il trampolino del sandbox è l'host stesso; l'entrypoint
usa `sh`, `mount` e coreutils. nmap, nuclei, trivy, cosign, Betterleaks, opengrep, ZAP e java **non** sono installati
nell'immagine: stanno solo nei rootfs dei rispettivi plugin.

| Versione | `ARG` |
|---|---|
| nuclei 3.11.1 | `NUCLEI_VERSION`, `NUCLEI_SHA256_AMD64`, `NUCLEI_SHA256_ARM64` |
| template di nuclei 10.5.2 | `NUCLEI_TEMPLATES_VERSION`, `NUCLEI_TEMPLATES_SHA256` (facoltativo) |
| trivy 0.76.2 | `TRIVY_VERSION`, `TRIVY_SHA256_AMD64`, `TRIVY_SHA256_ARM64` |
| cosign 3.1.4 (build e rootfs di `image-trust`) | `COSIGN_VERSION`, `COSIGN_SHA256_AMD64`, `COSIGN_SHA256_ARM64`; `TRIVY_COSIGN=0` salta la verifica della firma di trivy |
| Betterleaks 1.10.1 (rootfs di `repo-scan`) | `BETTERLEAKS_VERSION`, `BETTERLEAKS_SHA256_AMD64`, `BETTERLEAKS_SHA256_ARM64` |
| opengrep 1.33.1 (facoltativo, rootfs di `repo-scan`) | `OPENGREP=1` per includerlo (circa +45 MB), `OPENGREP_VERSION`, `OPENGREP_SHA256_AMD64`, `OPENGREP_SHA256_ARM64` |
| OWASP ZAP 2.17.0 (rootfs di `zap-baseline`) | `ZAP` (1 = incluso, 0 = immagine senza ZAP né `zap-baseline`, circa 400 MB in meno), `ZAP_VERSION`, `ZAP_SHA256` (quello di `ZapVersions.xml`) |
| JRE Eclipse Temurin 21 (solo per ZAP) | `TEMURIN_RELEASE`, `TEMURIN_FILE_VERSION`, `TEMURIN_SHA256_AMD64`, `TEMURIN_SHA256_ARM64` |
| nmap 7.95 | quello di Debian trixie |
| chrome-headless-shell 158.0.8127.88 (solo con `WEB_SCREENSHOT=1`, rootfs di `web-screenshot`) | `WEB_SCREENSHOT`, `CHROME_HEADLESS_VERSION`, `CHROME_HEADLESS_SHA256_AMD64`, `CHROME_HEADLESS_SHA256_ARM64` |

Architetture: `linux/amd64` e `linux/arm64`.

Dimensione: circa 870 MB (arm64), di cui 100 MB la base Debian, 60 MB
l'host, 295 MB i 69 plugin, 430 MB i rootfs (nuclei e i suoi 14 000
template, trivy, nmap con i suoi dati). A ogni avvio di un plugin l'host ne
copia il binario in `/plugin.bin` del suo rootfs (il kernel risolve
l'eseguibile dopo il chroot): nel livello scrivibile del container questo
occupa altri 300 MB circa.

### Un rootfs per plugin

Ogni binario di `PLUGIN_DIR` (`/opt/checkmate/plugins`) ha un rootfs con lo
stesso nome in `PLUGIN_DEPS_DIR` (`/opt/checkmate/deps`), che il seed gli
assegna da sé. Ognuno ha il suo, e non uno condiviso, perché l'host copia il
plugin in `/plugin.bin` del rootfs a ogni avvio: due plugin nello stesso
rootfs si scambierebbero il binario. Così **nessun** plugin gira fuori dal
sandbox, nemmeno quelli che non dichiarano dipendenze.

Ogni rootfs ha `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`,
`/tmp` (1777), il bundle delle CA (`/etc/ssl/certs/ca-certificates.crt`, per i
plugin che parlano HTTPS) e `resolv.conf`/`hosts`, che l'entrypoint rinfresca
a ogni avvio con quelli del container (con compose il resolver è
`127.0.0.11`, raggiungibile perché i plugin condividono la rete del
container). In più:

- `nmap-scan`: nmap, le sue librerie e `/usr/share/nmap`;
- `nuclei-scan`: nuclei e i template in `/usr/share/nuclei-templates`;
- `container-scan`: trivy e la cache in `/var/lib/trivy`, di `nobody`;
- `iac-scan`: lo stesso trivy, senza database (i check di configurazione
  sono embedded nel binario); la cache va in una cartella per run in `/tmp`.
- `sbom-generate`: lo stesso trivy, senza database delle vulnerabilità (un
  formato SBOM non le cerca); la cache va in una cartella per run, o in
  `/var/lib/trivy` (di `nobody`) con `"cache_dir": "/var/lib/trivy"`;
- `image-trust`: cosign, con la TUF root di sigstore in una cartella per
  run in `/tmp` (scaricata dal proxy netguard a ogni verifica);
- `repo-scan`: Betterleaks e, con `OPENGREP=1`, opengrep. Nessuno dei due
  fa rete (il clone lo fa il plugin, via netguard). Nessuna regola del
  Semgrep Registry: un pack di regole con licenza adatta si monta nel
  rootfs (per esempio in `/opt/checkmate/deps/repo-scan/opt/rules`) e si
  indica in `sast_rules_dir` (`/opt/rules`).
- `zap-baseline` (solo con `ZAP=1`): ZAP in `/opt/zap` (`zap.jar` e gli
  add-on in `plugin/`), la JRE in `/opt/zap/jre`, `java` in `/usr/bin` con un
  link relativo e le librerie di sistema di cui ha bisogno. ZAP gira solo
  dietro il proxy netguard e chiede il profilo `PLUGIN_MEMORY_MB=2048`,
  `PLUGIN_CPU_SECONDS=600` dell'immagine.
- `web-screenshot`, solo con `WEB_SCREENSHOT=1`: chrome-headless-shell in
  `/opt/chrome-headless-shell`, le sue librerie, quelle di NSS e i font
  (vedi [sotto](#web-screenshot-chromium)). Senza, il binario del plugin non
  è nell'immagine.

C'è anche un rootfs `base`, vuoto, per i plugin statici installati via API
(`"rootfs": "base"`).

I plugin `.so` (in-process, senza sandbox) non sono nell'immagine: gli
esempi `hello-scan` e `port-report` ci sono nella forma subprocess.
`install-repo` richiede il toolchain Go, che l'immagine non ha: i plugin si
installano caricando il binario (`POST /api/plugins/install`).

## Volumi

| Percorso | Volume di compose | Contenuto |
|---|---|---|
| `/data` | `checkmate-data` | `checkmate.db` (SQLite), `secret.key`, `storage/` (file e binari installati via repository), `plugins/installed/` (plugin installati via API), `plugins/keys/` (chiavi fidate per la firma), `tmp/`, `demo-tokens.env` in modalità demo |
| `/opt/checkmate/deps/container-scan/var/lib/trivy` | `trivy-cache` | Database e cache di trivy: sopravvive agli aggiornamenti dell'immagine |
| `/var/lib/postgresql/data` (servizio `postgres`) | `postgres-data` | Profilo `postgres` |
| `/var/lib/mysql` (servizio `mysql`) | `mysql-data` | Profilo `mysql` |

Il backup di un'istanza è il backup del database (vedi
[OPERATIONS.md](OPERATIONS.md#backup-e-ripristino)) più `secret.key` e
`plugins/` di `/data`.

## Variabili d'ambiente

Tutte quelle del server (elenco nel [README](../README.md#configurazione)) e
in [.env.example](../.env.example), con questi default nell'immagine:

| Variabile | Default nell'immagine |
|---|---|
| `BIND_ADDR` | `0.0.0.0` |
| `PORT` | `8080` |
| `DB_TYPE`, `DB_NAME` | `SQLITE`, `/data/checkmate.db` |
| `CHECKMATE_SECRET_KEY_FILE` | `/data/secret.key` |
| `FILE_STORAGE_TYPE`, `LOCAL_PATH_STORAGE` | `LOCAL`, `/data/storage` |
| `PLUGIN_DIR`, `PLUGIN_DEPS_DIR` | `/opt/checkmate/plugins`, `/opt/checkmate/deps` |
| `PLUGIN_INSTALL_DIR`, `PLUGIN_KEYS_DIR`, `PLUGIN_CLONE_DIR` | `/data/plugins/installed`, `/data/plugins/keys`, `/data/tmp` |
| `PLUGIN_MEMORY_MB`, `PLUGIN_CPU_SECONDS`, `PLUGIN_FILE_SIZE_MB` | `2048`, `600`, `4096` (sotto) |
| `TRIVY_CACHE_DIR`, `PLUGIN_ENV_ALLOW` | `/var/lib/trivy`, `TRIVY_CACHE_DIR` |

I limiti dei plugin sono più larghi dei default del server (512 MiB, 60 s,
1 GiB): nuclei carica il catalogo dei template e con 512 MiB muore con
`out of memory` prima di partire (ne vuole circa 1 GiB); il database di
trivy supera 1 GiB e scaricarlo fallisce con `file too large`; una scansione
lunga supera 60 s di CPU. Valgono per tutti i plugin; per un tetto
complessivo si limita il container.

Il servizio `checkmate` in `docker-compose.yml` ha già la **rotazione dei
log** (`logging: json-file` con `max-size: 10m`, `max-file: 5`), che evita che
i log crescano fino a riempire il disco. I **tetti di risorse** del container
(`mem_limit`, `cpus`, `pids_limit`) sono presenti ma **commentati**, con valori
di partenza ragionevoli: un tetto troppo basso ferma nuclei/trivy, quindi vanno
scelti in base alla RAM/CPU dell'host e a `FLOW_MAX_PARALLEL` (con 4 nodi
pesanti in parallelo servono circa `PLUGIN_MEMORY_MB` × 4 più il server) e poi
decommentati. I limiti di compose valgono per tutto, plugin compresi.

Oltre ai tetti del container, due limiti applicativi riducono il rischio che
lo scanner diventi un amplificatore di DoS o che un singolo principal saturi
host e rete (default pensati per non ostacolare l'uso normale): un **semaforo
globale** `MAX_ESECUZIONI_CONCORRENTI` (default 8, 0 = illimitato) sulle
esecuzioni di plugin/nodi contemporanee, e un **rate limiter per principal**
sugli endpoint che avviano esecuzioni e sulla prova LLM,
`RATE_LIMIT_AVVII_PER_MINUTO` (default 120, 0 = disattivato) con burst
`RATE_LIMIT_AVVII_BURST`, che oltre la soglia risponde `429` con `Retry-After`.
Entrambi in [.env.example](../.env.example).

`PLUGIN_ENV_ALLOW` include `TRIVY_CACHE_DIR`, così trivy usa la cache del
volume senza `cache_dir` nella config del nodo: chi cambia la lista deve
tenerla.

I segreti che i plugin mandano a un host scelto nel workflow (token di
Jira o DefectDojo, credenziali di un registry, password SSH e WinRM, token
di Kubernetes) partono solo verso gli host a cui sono legati in
`PLUGIN_SECRET_HOSTS`, nel `.env`: per esempio
`PLUGIN_SECRET_HOSTS=JIRA_TOKEN@jira.example.com,SSH_PW@*.corp.example.com`.
Non va in `PLUGIN_ENV_ALLOW`. Le forme ammesse sono in
[SECURITY](SECURITY.md#legame-segreto-host).

Variabili dell'entrypoint:

| Variabile | Default | Effetto |
|---|---|---|
| `CHECKMATE_DEMO` | `0` | `1` genera i token mancanti in `/data/demo-tokens.env` e salta i controlli sui token |
| `CHECKMATE_CGROUP` | `auto` | `auto` prepara il cgroup dei plugin e, se non si può, avvisa e prosegue; `required` senza cgroup non parte; `off` non ci prova |
| `<VAR>_FILE` | — | Per `API_TOKEN`, `ADMIN_TOKEN`, `METRICS_TOKEN`, `DB_PASSWORD`, `OIDC_CLIENT_SECRET`, `MINIO_SECRET_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`: il valore si legge dal file. Senza `_FILE` vale anche il secret di docker `/run/secrets/<var minuscola>` |

L'entrypoint, prima di avviare il server:

1. legge i segreti dai file;
2. usa `CHECKMATE_SECRET_KEY` (anche da `/run/secrets/checkmate_secret_key`)
   o, senza, genera `/data/secret.key` (0600) al primo avvio, e non lo
   sovrascrive mai;
3. **rifiuta di partire** senza `API_TOKEN` né SSO (`OIDC_ISSUER`), con un
   token d'esempio (`cambiami`, `changeme`, ...) o più corto di 24
   caratteri, salvo `CHECKMATE_DEMO=1`; con `DB_TYPE=POSTGRES`/`MYSQL` anche
   senza `DB_PASSWORD` o con una password banale (questo controllo vale pure
   per `backup`/`restore`); aggiunge `localhost` ad `ALLOWED_HOSTS` per
   l'healthcheck;
4. controlla le capability del sandbox (sotto) e, se mancano, si ferma con
   l'elenco invece di far fallire uno per uno i 69 plugin;
5. prepara il cgroup v2 dei plugin ed esporta `PLUGIN_CGROUP_PARENT`;
6. rinfresca `resolv.conf` e `hosts` nei rootfs.

`backup` e `restore` come comando (`docker compose run --rm checkmate
backup ...`) fanno solo i passi 1 e 2.

## Privilegi

Il server gira come **root nel container**, ma con cinque capability invece
delle quattordici di default di docker, e senza `--privileged`. I plugin
girano come `nobody` (65534), senza capability, con `no_new_privs` e il
proprio filtro seccomp. Ogni privilegio serve a un passo preciso del
trampolino ([plugin-dev/05-sandbox.md](plugin-dev/05-sandbox.md)):

| Impostazione | Perché |
|---|---|
| `cap_add: SYS_ADMIN` | Creare i namespace mount, PID, IPC e UTS del plugin (`clone` con `CLONE_NEW*`), rendere privata la propagazione dei mount e montare `/proc` nel rootfs; all'avvio, rimontare scrivibile `/sys/fs/cgroup` per il cgroup dei plugin |
| `cap_add: SYS_CHROOT` | Il `chroot` nel rootfs del plugin |
| `cap_add: SETUID`, `SETGID` | Passare a `PLUGIN_UID`/`PLUGIN_GID` (nobody) e svuotare i gruppi supplementari |
| `cap_add: KILL` | Terminare i plugin, che girano con un altro uid (timeout, chiusura) |
| `cap_drop: ALL` | Tutte le altre capability di default (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `MKNOD`, `NET_RAW`, ...) non servono: il server non legge file altrui né crea device |
| `cap_add: NET_BIND_SERVICE`, `NET_RAW` (commentate) | Solo se un amministratore concede quella capability a un plugin ([05-sandbox.md](plugin-dev/05-sandbox.md#capability-per-plugin)): il server può dare al plugin solo ciò che ha, e un plugin con una capability che il container non ha non parte. Gli altri plugin restano senza |
| `cap_add: NET_ADMIN` (commentata) | Solo con `PLUGIN_NETNS=on` ([network namespace per esecuzione](DESIGN-SANDBOX-RETE.md)): serve all'**host** per portare su `lo` (e in futuro veth/nft) nel netns dedicato al plugin. Non la riceve nessun plugin. Non allarga la superficie oltre `SYS_ADMIN`, che il container ha già ed è strettamente più potente. Senza, l'entrypoint declassa `PLUGIN_NETNS` a `off` con un avviso (`required` invece fa fallire l'avvio) |
| `security_opt: apparmor:unconfined` | Il profilo AppArmor `docker-default` vieta `mount`: senza, il trampolino non monta `/proc` e nessun plugin parte. Serve sugli host con AppArmor (Ubuntu, Debian); su Docker Desktop e sugli host senza AppArmor non ha effetto. In alternativa un profilo derivato da `docker-default` che ammetta `mount fstype=proc` e il remount di `/sys/fs/cgroup` |
| `security_opt: no-new-privileges:true` | Nessun processo del container può acquisire privilegi con un binario setuid. Non intralcia il sandbox, che parte già con le capability che gli servono |
| seccomp | Resta il profilo di default di docker: con `CAP_SYS_ADMIN` ammette da sé `unshare`, `mount`, `clone` con i flag di namespace e `clone3` (usato per `CLONE_INTO_CGROUP`). Nessun profilo personalizzato |
| `cgroup: private` | Il container vede il proprio cgroup come radice di `/sys/fs/cgroup` (il default di docker su cgroup v2, esplicito per gli host configurati diversamente) |

Il cgroup: l'entrypoint rimonta `/sys/fs/cgroup` scrivibile (solo nel mount
namespace del container: con `cgroupns=private` è il sottoalbero del
container e nient'altro), sposta i propri processi in `host/`, abilita il
controller `pids` e crea `plugins/`. Ogni plugin nasce in un cgroup
`plugins/plugin-*` con `pids.max` = `PLUGIN_MAX_PIDS` (256). Il cgroup del
container resta sotto il controllo di docker: i limiti di compose
(`mem_limit`, `pids_limit`, `cpus`) valgono per tutto, plugin compresi.

Perché non si può fare a meno di root nel container: chroot e namespace
vanno creati nel namespace utente in cui vive il rootfs, e un processo non
root non ha `CAP_SYS_ADMIN` lì. Il sandbox non usa `CLONE_NEWUSER`
(renderebbe impossibile il chroot per un host non privilegiato). Con
`userns-remap` o docker rootless il "root" del container è già un utente
non privilegiato dell'host: è la configurazione più restrittiva, ma non è
stata verificata con questa immagine (il montaggio di `/proc` in un
namespace utente non iniziale ha vincoli in più).

Cosa non serve: `--privileged`, `CAP_NET_RAW` (nmap usa
`-sT`, connect scan; `-O` richiederebbe `PLUGIN_UID=0` e `NET_RAW`; un plugin
che ne ha bisogno la riceve da solo, con la concessione e il `cap_add`
commentato), l'accesso
al socket di docker (trivy analizza le immagini dal registry,
`image_source: remote`).

`CAP_NET_ADMIN` non serve nella configurazione di default: lo richiede l'host
**solo** se si attiva il network namespace per esecuzione
([`PLUGIN_NETNS=on`](DESIGN-SANDBOX-RETE.md)), per portare su `lo` nel netns
del plugin. Va aggiunto a `cap_add` (la riga commentata) insieme al flag; non
amplia i privilegi rispetto a `SYS_ADMIN`, già presente e strettamente più
potente. Senza la capability, con `PLUGIN_NETNS=on` l'entrypoint ripiega sul
comportamento attuale (netns condiviso) e lo segnala nei log.

Cosa resta aperto: la rete dei plugin è quella del container (niente
`CLONE_NEWNET`, uno scanner deve raggiungere la rete). Un plugin raggiunge
quindi gli altri servizi della rete di compose, compreso il database: per
questo Postgres e MySQL hanno una password, e le chiamate verso destinazioni
scelte dall'utente passano da netguard ([05-sandbox.md](plugin-dev/05-sandbox.md#rete-in-uscita-netguard)).

## Postgres e MySQL

Il database di default è SQLite nel volume. Con Postgres, in `.env`:

```sh
DB_TYPE=POSTGRES
DB_HOST=postgres
DB_NAME=checkmate
DB_PASSWORD=...        # openssl rand -hex 24
```

e poi `docker compose --profile postgres up -d`. Con MySQL `DB_TYPE=MYSQL`,
`DB_HOST=mysql` e `--profile mysql`. Il server aspetta che il database sia
healthy. Nella rete di compose il database non ha TLS: compose imposta
`DB_SSLMODE=disable` e `DB_TLS=false`; con un database esterno non loopback
vanno messi a `verify-full` / `true`. Se li lasci **vuoti** e `DB_HOST` non è
loopback, il server sceglie da solo un default sicuro (`sslmode=require` /
`tls=true`) e lo scrive nei log; per il vecchio comportamento opportunistico
imposta `DB_SSLMODE=prefer` / `DB_TLS=preferred`. `DB_PORT` di default è 5432
o 3306.

Con `DB_TYPE=POSTGRES` o `MYSQL` l'entrypoint **rifiuta di partire** senza
`DB_PASSWORD` o con un valore banale (`password`, `postgres`, ...): i plugin
girano nella stessa rete di compose e raggiungono direttamente il database
(vedi [Privilegi](#privilegi)), quindi una password debole aggira lo strato
API/Guard, e una vuota manda l'immagine Postgres in crash-loop. La password
si può passare anche con `DB_PASSWORD_FILE` o un secret di docker. SQLite non
ha password e non è toccato dal controllo.

Spostare un'istanza da SQLite a Postgres o MySQL:
[OPERATIONS.md](OPERATIONS.md#da-sqlite-a-postgres-o-mysql).

## Template di nuclei e database di trivy

**Template di nuclei.** Sono quelli della release fissata da
`NUCLEI_TEMPLATES_VERSION`, presi al momento della build: il plugin passa
`-disable-update-check` e non li aggiorna da sé. Per aggiornarli si
ricostruisce l'immagine:

```sh
docker build -t checkmate --build-arg NUCLEI_TEMPLATES_VERSION=10.6.0 .
```

(la release è su <https://github.com/projectdiscovery/nuclei-templates/releases>;
con `NUCLEI_TEMPLATES_SHA256` si fissa anche il contenuto dell'archivio).
Senza ricostruire, una directory di template si può montare sopra quella
dell'immagine, in sola lettura e leggibile da `nobody`:

```yaml
    volumes:
      - ./nuclei-templates:/opt/checkmate/deps/nuclei-scan/usr/share/nuclei-templates:ro
```

**Database di trivy.** Di default l'immagine non lo contiene: alla prima
analisi trivy lo scarica (circa 1,8 GB da `mirror.gcr.io`/`ghcr.io`) nel
volume `trivy-cache` e poi lo aggiorna da sé quando è vecchio. Per le
installazioni senza accesso a Internet:

```sh
docker build -t checkmate --build-arg TRIVY_DB=1 .                    # database delle vulnerabilità
docker build -t checkmate --build-arg TRIVY_DB=1 --build-arg TRIVY_JAVA_DB=1 .   # anche quello dei jar
```

Per il SAST di [repo-scan](plugins/repo-scan.md):

```sh
docker build -t checkmate --build-arg OPENGREP=1 .
```

e nei nodi `container-scan` `"skip_db_update": true` (con `"offline_scan":
true` se non c'è nemmeno Maven Central). Il volume `trivy-cache` si
inizializza dall'immagine solo quando è vuoto: dopo aver ricostruito con un
database più recente va rimosso (`docker compose down`, `docker volume rm
checkmate_trivy-cache`). Per aggiornare il database senza ricostruire,
con il server acceso:

```sh
docker compose exec checkmate sh -c 'chroot --userspec=65534:65534 /opt/checkmate/deps/container-scan \
  /usr/local/bin/trivy image --download-db-only --no-progress --cache-dir /var/lib/trivy'
```

**Versioni di nuclei e trivy.** Si cambiano gli `ARG` del `Dockerfile` con
il checksum del file `*_checksums.txt` della nuova release:

```sh
v=3.12.0
curl -sL https://github.com/projectdiscovery/nuclei/releases/download/v$v/nuclei_${v}_checksums.txt | grep linux_
```

Per trivy, oltre al checksum, la build verifica con cosign il bundle
`trivy_<v>_<arch>.tar.gz.sigstore.json` della release: il certificato deve
essere quello del workflow `reusable-release.yaml` di `aquasecurity/trivy` al
tag `v<v>`, emesso per GitHub Actions. Una release firmata altrove, o un
archivio sostituito dopo la firma, fermano la build. La verifica scarica la
radice di fiducia di Sigstore: una build senza accesso a Sigstore si fa con
`--build-arg TRIVY_COSIGN=0`, e resta solo il checksum. cosign serve solo
nello stadio `tools` e non arriva nell'immagine.

## web-screenshot (Chromium)

[web-screenshot](plugins/web-screenshot.md) fotografa le pagine con
chrome-headless-shell (Chrome for Testing), circa 300 MB fra binario,
librerie e font: la maggior parte delle installazioni non lo vuole, e
l'immagine di default non lo contiene (né contiene il plugin). Il profilo
con Chromium si sceglie alla build:

```sh
docker build -t checkmate --build-arg WEB_SCREENSHOT=1 .
# oppure, con compose: WEB_SCREENSHOT=1 in .env, poi
docker compose build && docker compose up -d
```

Lo zip della release fissata negli `ARG` è verificato con il suo sha256
(Google non pubblica un file di checksum: il valore è quello della pagina di
Chrome for Testing) e va solo nel rootfs di `web-screenshot`; una libreria
mancante fa fallire la build, non il plugin. A runtime servono:

- il proxy netguard (`PLUGIN_NETGUARD_PROXY`, acceso di default): senza, il
  plugin non parte, perché Chromium aprirebbe le connessioni da sé;
- `PLUGIN_MEMORY_MB` ≥ 1536 (l'immagine usa 2048) e qualche decina di
  processi e thread (`PLUGIN_MAX_PIDS`, 256).

Per aggiornarlo si cambiano `CHROME_HEADLESS_VERSION` e i due sha256 con
quelli della nuova release:

```sh
v=158.0.8127.88
for a in linux64 linux-arm64; do curl -sL "https://storage.googleapis.com/chrome-for-testing-public/$v/$a/chrome-headless-shell-$a.zip" | sha256sum; done
```

## Aggiornamento

```sh
git pull
docker compose build
docker compose up -d
```

- Il database si migra da sé all'avvio. Prima di un aggiornamento conviene
  un backup ([OPERATIONS.md](OPERATIONS.md#con-docker)).
- I plugin dell'immagine si riallineano da soli: il record di un plugin il
  cui binario è cambiato non supera la verifica d'integrità, viene
  disabilitato (nel log una riga `SICUREZZA: plugin ... NON caricato e
  disabilitato`) e subito reinstallato dal seed con il checksum nuovo. Dopo
  un aggiornamento quella riga è attesa per i plugin cambiati; fuori da un
  aggiornamento no, e va indagata.
- I plugin installati via API stanno in `/data/plugins/installed` e
  restano. Se usavano un rootfs dell'immagine, lo ritrovano.
- `secret.key` resta nel volume: le impostazioni cifrate restano leggibili.
- Su MySQL la prima partenza dopo questa versione converte le colonne di
  testo lungo da `TEXT` a `LONGTEXT` (vedi
  [OPERATIONS.md](OPERATIONS.md#da-sqlite-a-postgres-o-mysql)): su un
  database grande l'`ALTER TABLE` richiede un po' di tempo.

## Test dell'immagine

```sh
make docker-build       # docker build -t checkmate:dev .
make docker-smoke       # scripts/docker-smoke.sh
make docker-roundtrip   # scripts/docker-backup-roundtrip.sh
```

`scripts/docker-smoke.sh` avvia lo stack con il profilo `test` (un nginx come
bersaglio) in un progetto compose separato, che non legge il `.env` del
repository, e verifica che: il server diventi healthy; tutti i 69 plugin
siano caricati, `nmap-scan`, `nuclei-scan` e `container-scan` compresi; il
cgroup dei plugin sia attivo (`CHECKMATE_CGROUP=required`); ogni plugin
abbia un rootfs; un workflow port-scan + http-headers + nuclei-scan (solo il
tag `tech`) + nmap-scan contro `http://web` termini con `SUCCESS` e trovi la
porta 80; con un'immagine costruita con `WEB_SCREENSHOT=1`, anche che
web-screenshot sia caricato e fotografi `http://web`. Poi smonta tutto, volumi compresi (`SMOKE_KEEP=1` lo lascia
acceso). La CI li esegue entrambi, senza push dell'immagine.

## Problemi frequenti

**`entrypoint: ERRORE: mancano le capability del sandbox dei plugin`.** Il
container è partito senza `cap_add`: va avviato con `docker-compose.yml` o
con i flag di [Avvio rapido](#avvio-rapido).

**`trampolino plugin: mount di /proc ...: permission denied`** nel log, e i
plugin non si caricano. AppArmor: manca `apparmor:unconfined` (o il profilo
personalizzato). Su un host con SELinux in enforcing (non verificato) può
servire anche `label:disable`.

**`ATTENZIONE: cgroup per i plugin non disponibile`.** Senza il cgroup i
plugin partono, ma senza limite a processi e thread. Cause: cgroup v1 sul
host (`stat -fc %T /sys/fs/cgroup` deve dire `cgroup2fs`), `cgroup: host`,
il controller `pids` non delegato al container. `CHECKMATE_CGROUP=required`
fa fallire l'avvio invece di avvisare.

**`API_TOKEN è un valore d'esempio` / `è troppo corto`.** Generare i token
con `openssl rand -hex 32`. `ADMIN_TOKEN` e `METRICS_TOKEN` devono essere
diversi da `API_TOKEN`.

**`403 host non consentito`.** Il nome usato nel browser (o dal proxy, header
`Host`) va aggiunto ad `ALLOWED_HOSTS`.

**nuclei-scan: `fatal error: runtime: out of memory`.** `PLUGIN_MEMORY_MB`
è stato abbassato sotto i 1024 MiB circa che nuclei chiede per i template, o
coperto da un `PLUGIN_MEMORY_MB=` vuoto in `.env` (una variabile vuota in
`env_file` vale stringa vuota, non il default dell'immagine).

**container-scan: `write /var/lib/trivy/db/trivy.db: file too large`.** Lo
stesso per `PLUGIN_FILE_SIZE_MB`: il database di trivy supera 1 GiB.

**container-scan: `failed to download vulnerability DB`** in un ambiente
senza Internet. Costruire l'immagine con `TRIVY_DB=1` e usare
`skip_db_update` nei nodi.

**Un plugin non risolve i nomi.** I rootfs ricevono `resolv.conf` del
container a ogni avvio: dopo aver cambiato il DNS del container basta
riavviarlo.

**`handshake ... EOF` per un plugin installato via API.** Il binario è
dinamico e nel rootfs non c'è libc: va compilato con `CGO_ENABLED=0`
([05-sandbox.md](plugin-dev/05-sandbox.md#binari-statici)).

**Spazio su disco.** La build usa le cache di BuildKit (moduli Go, build
cache, npm): `docker builder prune` le libera. Le immagini ricostruite
restano come `<none>`: `docker image prune`.
