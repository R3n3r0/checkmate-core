# 5. Il sandbox

Riferimenti: `pluginhost/exec_linux.go` (trampolino), `pluginhost/sandbox.go`
(`Limits`), `pluginhost/env.go`, `pluginhost/seccomp_linux.go`,
`pluginhost/rlimit_linux.go`, `pluginhost/cgroup_linux.go`,
`pluginhost/rootfs.go`, `scripts/plugin-rootfs.sh`, `plugins/netguard`.

Vale per il runtime subprocess. Un `.so` non ha sandbox
([04-runtimes.md](04-runtimes.md)).

## Due modalità

| | Senza rootfs | Con rootfs |
|---|---|---|
| Quando | Plugin in `PLUGIN_DIR` senza rootfs omonimo, plugin `trusted`, sviluppo con `PLUGIN_ALLOW_UNSANDBOXED=1` | Sempre per un plugin `untrusted` installato via API; sempre se il manifest ha `Requires` |
| Filesystem | Quello dell'host, con l'uid dello scanner | Solo il rootfs (chroot) |
| Utente | Quello dello scanner | `PLUGIN_UID`/`PLUGIN_GID`, default 65534 (`nobody`), senza capability (tranne quelle concesse al plugin, vedi sotto), `no_new_privs` |
| Namespace (Linux) | Nessuno | mount, PID, IPC, UTS; `/proc` privato |
| seccomp (Linux amd64/arm64) | No | Sì |
| rlimit (Linux) | Sì, applicati con `prlimit` subito dopo l'avvio | Sì, applicati prima della exec |
| Ambiente | Filtrato | Filtrato |
| Rete | Quella dell'host | Quella dell'host |

Senza rootfs un plugin legge il filesystem dell'host con i permessi dello
scanner (database SQLite, `.env`, chiavi): per questo l'API rifiuta un plugin
non fidato senza rootfs.

## Cosa succede all'avvio con un rootfs (Linux)

L'host non esegue subito il plugin: esegue una copia di sé stesso (il
"trampolino") con dei marcatori nell'ambiente, nei namespace nuovi. Il
trampolino, nell'ordine:

1. imposta i rlimit, finché è root;
2. rende privata la propagazione dei mount;
3. monta `/proc` nel rootfs (`nosuid`, `nodev`, `noexec`), se `MountProc`
   (attivo di default);
4. fa `chroot` sul rootfs e `chdir /`;
5. se al plugin sono concesse capability, toglie tutte le altre dal bounding
   set;
6. passa a `PLUGIN_UID`/`PLUGIN_GID` con gruppi supplementari vuoti, tiene
   solo le capability concesse (permitted, effective, ambient) e attiva
   `no_new_privs`;
7. reimposta il segnale di morte del padre;
8. installa il filtro seccomp;
9. esegue `/plugin.bin` con l'ambiente filtrato, senza i marcatori.

Prima di ogni avvio l'host copia il binario del plugin in `/plugin.bin` dentro
il rootfs (con un temporaneo `O_EXCL|O_NOFOLLOW` e un rename). Il kernel
risolve l'eseguibile dopo il chroot: un binario che sta solo sull'host non
sarebbe raggiungibile.

Il chroot e i namespace richiedono che l'host giri come root (o con
`CAP_SYS_ADMIN`). Senza, l'avvio fallisce con un errore esplicito invece di
eseguire il plugin senza l'isolamento promesso.

Fuori da Linux resta solo il chroot (macOS, BSD), sempre da root; niente
namespace, rlimit, seccomp né `Pdeathsig`. Su Windows un plugin con rootfs
viene rifiutato.

## Cosa un plugin può e non può fare

| Può | Non può |
|---|---|
| Aprire connessioni di rete verso qualunque destinazione (la rete è quella dell'host) | Vedere i file dell'host fuori dal rootfs |
| Leggere i file del rootfs leggibili da `nobody` | Vedere o segnalare i processi dell'host |
| Scrivere in `/tmp` del rootfs (1777) | Montare, smontare, fare `chroot`, `unshare`, `setns`, `pivot_root` |
| Creare processi e thread (con `PLUGIN_CGROUP_PARENT`, al massimo `PLUGIN_MAX_PIDS`) | `ptrace`, leggere la memoria di altri processi |
| Eseguire i comandi presenti nel rootfs | Caricare moduli del kernel, `kexec`, `bpf`, `perf_event_open`, `io_uring`, `userfaultfd`, keyring |
| Leggere le variabili di base e quelle in `PLUGIN_ENV_ALLOW` | Leggere il resto dell'ambiente dell'host |
| | Cambiare ora, hostname, swap, quote; riavviare la macchina |
| | Riottenere privilegi con un binario setuid (`no_new_privs`) |

Attenzione:

- Il rootfs è condiviso da tutti i plugin installati con lo stesso nome di
  rootfs, e persiste: ciò che un plugin lascia in `/tmp` lo vedono il run
  successivo e gli altri plugin di quel rootfs. Non lasciarci dati sensibili,
  e non fidarsi di ciò che ci si trova.
- La rete non è isolata (niente `CLONE_NEWNET`): un plugin raggiunge i
  servizi in ascolto sul loopback dell'host e la rete interna. È voluto, perché
  uno scanner deve raggiungere la rete; ed è il motivo per cui le chiamate
  verso destinazioni scelte dall'utente passano da netguard (sotto).
- `PATH` e `HOME` hanno il valore dell'host, risolto dentro il rootfs: `HOME`
  di solito non esiste lì dentro.

## seccomp

Su Linux amd64 e arm64, con un rootfs, un filtro BPF (denylist, non
allowlist) nega con `EPERM`:

- mount e namespace: `mount`, `umount2`, `pivot_root`, `chroot`, `unshare`,
  `setns`, la nuova API di mount (`fsopen`, `fsconfig`, `fsmount`, `fspick`,
  `move_mount`, `open_tree`, `mount_setattr`), `open_by_handle_at`,
  `name_to_handle_at`;
- `clone` con flag di namespace (`CLONE_NEWUSER`, `NEWNS`, `NEWPID`, `NEWNET`,
  `NEWIPC`, `NEWUTS`, `NEWCGROUP`);
- `ptrace`, `process_vm_readv`, `process_vm_writev`;
- moduli e kernel: `init_module`, `finit_module`, `delete_module`,
  `kexec_load`, `bpf`, `perf_event_open`, `io_uring_*`, `userfaultfd`,
  `keyctl`, `add_key`, `request_key`;
- stato della macchina: `reboot`, `swapon`, `swapoff`, `acct`,
  `settimeofday`, `clock_settime`, `adjtimex`, `clock_adjtime`,
  `sethostname`, `setdomainname`, `quotactl`, `syslog`, `lookup_dcookie`,
  `vhangup`.

`clone3` risponde `ENOSYS`: libc e il runtime Go ripiegano su `clone`, i cui
flag il filtro può leggere. Una syscall di un'altra ABI (i386 o x32 su
amd64) uccide il processo. Uno strumento che ha bisogno di una delle chiamate
negate non funziona nel rootfs: `PLUGIN_SECCOMP=0` spegne il filtro per
**tutti** i plugin. Su altre architetture va spento, altrimenti i plugin con
rootfs non partono.

## Limiti di risorse

| Limite | Default | Meccanismo | Effetto |
|---|---|---|---|
| Memoria | 512 MiB (`PLUGIN_MEMORY_MB`) | `RLIMIT_DATA` | Le allocazioni oltre falliscono; un programma Go muore con `out of memory` |
| CPU | 60 s cumulativi per processo (`PLUGIN_CPU_SECONDS`) | `RLIMIT_CPU` | Il kernel uccide il processo, che riparte alla chiamata successiva |
| File aperti | 4096 | `RLIMIT_NOFILE` | `too many open files`: pesa sul parallelismo delle connessioni |
| Dimensione dei file | 1 GiB (`PLUGIN_FILE_SIZE_MB`) | `RLIMIT_FSIZE` | `SIGXFSZ` oltre |
| Processi e thread | 256 | `pids.max` di un cgroup v2, solo con `PLUGIN_CGROUP_PARENT` | `fork`/`clone` falliscono; senza il cgroup non c'è limite |
| Messaggi | 32 MiB | Lettura dello stdout | Vedi [04-runtimes.md](04-runtimes.md#limiti-dei-messaggi) |

`PLUGIN_MEMORY_MB`, `PLUGIN_CPU_SECONDS` e `PLUGIN_FILE_SIZE_MB` valgono per
tutti i plugin (0 = nessun limite) e per i comandi che avviano, che ereditano
i rlimit. Gli strumenti esterni ne hanno bisogno: nuclei, che all'avvio carica
il catalogo dei template, con 512 MiB muore prima di partire e chiede circa
1 GiB; il database di trivy supera 1 GiB e scaricarlo fallisce con `file too
large`. L'immagine Docker li porta a 2048 MiB, 600 s e 4096 MiB
([DOCKER.md](../DOCKER.md)).

`RLIMIT_DATA` e non `RLIMIT_AS`: il runtime Go riserva all'avvio una vasta
area virtuale che con `RLIMIT_AS` lo farebbe morire prima di partire.
`RLIMIT_NPROC` non si usa: conta i processi per uid, e tutti i plugin nel
rootfs girano come `nobody`.

### Cgroup per plugin

Per limitare processi e thread di ogni plugin serve un cgroup v2 delegato allo
scanner. In cgroup v2 un nodo che contiene processi non può abilitare
controller per i figli, quindi lo scanner deve stare in un sotto-cgroup suo e
i plugin in un altro. Un esempio con systemd (non verificato su ogni
distribuzione), con `Delegate=yes` nella unit e questo script come `ExecStart`:

```sh
#!/bin/sh
d=/sys/fs/cgroup/system.slice/checkmate.service
mkdir -p "$d/host" "$d/plugins"
echo $$ > "$d/host/cgroup.procs"          # lo scanner esce dal nodo del servizio
echo +pids > "$d/cgroup.subtree_control"  # ora il nodo è vuoto: pids per host/ e plugins/
export PLUGIN_CGROUP_PARENT="$d/plugins"
exec /usr/local/bin/checkmate
```

Lo scanner abilita da sé `pids` in `plugins/`, crea un cgroup `plugin-*` a ogni
avvio di un plugin, con `pids.max` uguale a `PLUGIN_MAX_PIDS`, e lo rimuove
quando il plugin termina. Il plugin nasce già nel suo cgroup
(`CLONE_INTO_CGROUP`, kernel 5.7 o successivo). Se `PLUGIN_CGROUP_PARENT` è
impostato e il cgroup non si può creare, il plugin non parte.

## Ambiente e segreti

Un plugin non eredita l'ambiente dell'host. Riceve solo:

- `PATH`, `HOME`, `LANG`, `LC_ALL`, `TZ`, `TMPDIR`, se impostate sull'host;
- `PLUGIN_SECRET_HOSTS`, i legami segreto-host (sotto);
- le variabili elencate in `PLUGIN_ENV_ALLOW`, separate da virgola: nomi
  esatti (`ANTHROPIC_API_KEY`) o prefissi con `*` finale (`NOTIFY_*`). Un `*`
  da solo non autorizza nulla.

Lo schema per i segreti (token, password, chiavi API) è quello di `notify` e
`llm-router`:

1. la config del nodo contiene il **nome** della variabile, mai il valore
   (la config è salvata nel workflow e restituita dall'API);
2. il plugin legge il valore con `os.Getenv(nome)`;
3. l'operatore autorizza la variabile in `PLUGIN_ENV_ALLOW`.

```go
type config struct {
	// TokenEnv è il nome della variabile d'ambiente con il token.
	TokenEnv string `json:"token_env"`
}

token := os.Getenv(cfg.TokenEnv)
if token == "" {
	return plugincontract.Output{}, fmt.Errorf("variabile %s vuota o non autorizzata in PLUGIN_ENV_ALLOW", cfg.TokenEnv)
}
```

Conviene documentare un prefisso proprio (`MYCHECK_*`) così che l'operatore lo
autorizzi senza aprire ad altro. Il messaggio d'errore cita il nome della
variabile, mai il valore.

**Se l'host di destinazione lo sceglie il workflow** (una `base_url`, un
registry, il server SSH che arriva dal nodo a monte), il segreto deve essere
legato a quell'host: altrimenti chi modifica il workflow punta il plugin su
un server suo e riceve il token. Prima di inviarlo si chiama
`plugins/segreti`, che legge i legami `NOME@host` dell'operatore da
`PLUGIN_SECRET_HOSTS`:

```go
if err := segreti.Legato(cfg.TokenEnv, baseURL); err != nil {
	return plugincontract.Output{}, fmt.Errorf("token_env: %w", err)
}
```

`host` può essere un nome, `host:porta` o una URL intera. I plugin che usano
`plugins/consegna` hanno `consegna.SegretoPer(campo, nome, host)`, che legge
il segreto e verifica il legame insieme. Un segreto che va solo a host fissi
nel codice (l'API di un servizio SaaS) non ne ha bisogno. Nei test, un
`TestMain` può legare le variabili del pacchetto con `NOME@*`, e un test
dedicato verifica il rifiuto senza legame. Le forme ammesse sono in
[SECURITY](../SECURITY.md#legame-segreto-host).

## Rete in uscita: netguard

Un plugin che apre connessioni verso destinazioni **scelte da chi scrive il
workflow** (una URL in config, un webhook, un endpoint da interrogare) deve
passare da `plugins/netguard`. Non è facoltativo: senza, chiunque possa
modificare un workflow legge le credenziali della macchina dai metadata cloud
(`169.254.169.254`) e ne riporta il contenuto nell'esito del nodo.

```go
import "go-va-continous-scanner/plugins/netguard"

resp, err := netguard.Client(timeout).Do(req)
if err != nil {
	return plugincontract.Output{}, fmt.Errorf("chiamata a %s fallita: %w",
		netguard.Oscura(cfg.URL), netguard.SenzaURL(err))
}
```

Cosa fa:

- controlla l'IP **già risolto** subito prima della connect (`net.Dialer.Control`):
  DNS rebinding e redirect verso un indirizzo vietato vengono fermati,
  perché ogni redirect ridialoga;
- blocca sempre link-local (`169.254.0.0/16`, `fe80::/10`), i metadata noti
  (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`) e il loro
  equivalente NAT64;
- con `NETGUARD_BLOCK_PRIVATE=1` blocca anche loopback, reti private, CGNAT
  e `0.0.0.0/8`. La variabile va autorizzata in `PLUGIN_ENV_ALLOW`, altrimenti
  il plugin non la vede;
- segue al massimo 5 redirect;
- ignora `HTTP_PROXY`/`HTTPS_PROXY`: con un proxy il controllo vedrebbe solo
  l'indirizzo del proxy;
- con gli ambiti autorizzati dell'esecuzione (`Input.NetScope`, che l'SDK
  imposta da sé) rifiuta, o in `registra` scrive nel log, ogni connessione
  verso un host fuori, confrontando il nome prima di risolverlo
  ([02-contract.md](02-contract.md#ambiti-autorizzati-e-netguard)).

Per connessioni TCP non HTTP: `netguard.Dialer(timeout)`. Per verificare un
indirizzo già in mano: `netguard.Verifica(ip)`. Gli errori di blocco
avvolgono `netguard.ErrBloccato` (`errors.Is`). `SenzaURL` toglie la URL
dagli errori di `net/http`, `Oscura` riduce una URL a `schema://host`.

I plugin di scansione (`port-scan`, `nmap-scan`) non passano da netguard:
raggiungere la rete interna è il loro scopo, e restituiscono solo stati di
porte, non contenuti. Un plugin che **restituisce contenuti** letti da una
destinazione scelta dall'utente (corpo HTTP, banner lunghi) è nell'altro caso.

`netguard` dipende solo dalla standard library e da `services/policy` (che
è solo libreria standard, per leggere le voci degli ambiti come la policy):
un plugin fuori da questo
repository può portarne una copia (vedi [07-packaging.md](07-packaging.md)).

## Proxy netguard per gli strumenti esterni

Un plugin che lancia un binario esterno (trivy, nuclei, ZAP per
zap-baseline, in futuro Chromium) non controlla le connessioni che quel binario apre da sé: il
controllo preventivo del plugin (`netguard.Verifica` sul nome risolto prima
di lanciarlo) non vede i redirect, gli host a cui un registry rimanda i
layer, né un DNS che cambia risposta fra il controllo e l'uso.

Per questi plugin l'host avvia un **proxy netguard locale per ogni
esecuzione**. Il plugin lo chiede nel manifest:

```go
Manifest{
	Name:          "container-scan",
	Requires:      []string{"trivy"},
	NetguardProxy: true,
}
```

e riceve la URL in `Input.Proxy`, che consegna allo strumento:

```go
if in.Proxy != "" {
	if err := netguard.ValidaURLProxy(in.Proxy); err != nil {
		return plugincontract.Output{}, err
	}
	cmd.Env = append(cmd.Env, netguard.ProxyEnv(in.Proxy)...)
}
```

Come funziona:

- il proxy vive nel processo dell'host (`plugins/netguard/proxy.go`,
  avviato da `Registry.Execute`), in ascolto su `127.0.0.1` con una porta
  casuale. Il plugin non ha un namespace di rete suo, quindi lo raggiunge
  anche dal rootfs;
- ogni esecuzione ha una credenziale casuale (`Proxy-Authorization: Basic`),
  confrontata in tempo costante: un altro processo non può usare il proxy di
  un'esecuzione altrui. La URL (`http://checkmate:<token>@127.0.0.1:<porta>`)
  è un segreto di breve durata: non va in log, risultati, finding né errori,
  e in argv solo se lo strumento non sa leggerla altrimenti (nuclei la legge
  da un file con `-proxy`);
- `CONNECT host:porta` apre un tunnel TCP (HTTPS e qualunque protocollo che
  lo usa); le richieste in chiaro con URL assoluta `http://` sono inoltrate
  senza `Proxy-Authorization` né `X-Forwarded-For`. HTTPS senza CONNECT e le
  richieste non da proxy sono rifiutate con 400;
- ogni connessione passa dal Dialer di netguard: l'indirizzo è controllato
  **dopo** la risoluzione fatta dal proxy, subito prima della connect. Una
  destinazione vietata riceve **403** con il motivo; il log dell'host
  riporta, a fine esecuzione, le destinazioni rifiutate come `host:porta`,
  mai path o query;
- al massimo 64 connessioni contemporanee (oltre: 503), 15 secondi per
  aprirne una, un tunnel fermo da 5 minuti in entrambe le direzioni si
  chiude. A fine esecuzione l'host chiude il proxy e i tunnel ancora aperti;
- le regole sono quelle dell'host: `NETGUARD_BLOCK_PRIVATE` nell'ambiente
  dello scanner vale per il proxy anche se non è in `PLUGIN_ENV_ALLOW`;
- `Input.Proxy` lo scrive solo l'host: un valore passato da chi chiama
  (`/api/plugins/execute`, un nodo a monte) viene azzerato, e un plugin senza
  `NetguardProxy` non riceve nulla.

Limiti:

- il proxy è **cooperativo**: lo strumento lo usa perché glielo dice
  l'ambiente o un flag. Uno strumento che ignora le variabili di proxy, o un
  protocollo che non passa da un proxy HTTP (i template `network`, `ssl` e
  `dns` di nuclei), esce direttamente. Il controllo preventivo del plugin
  resta necessario;
- le richieste verso `localhost` e `127.0.0.1` non passano mai dal proxy
  (regola di `net/http` per `HTTP_PROXY`): con `NETGUARD_BLOCK_PRIVATE` le
  rifiuta il controllo preventivo;
- il proxy non si concatena a un proxy aziendale. Dove serve,
  `PLUGIN_NETGUARD_PROXY=0` lo spegne per tutti i plugin, e gli strumenti
  tornano a fare rete da soli con il solo controllo preventivo.

Lo usano [container-scan](../plugins/container-scan.md) e
[iac-scan](../plugins/iac-scan.md) (sempre) e
[nuclei-scan](../plugins/nuclei-scan.md) (con `netguard_proxy`).

## Binari statici

In un rootfs base non c'è libc. Un binario dinamico non parte e il
caricamento fallisce con `handshake ... EOF`. Per Go:

```sh
CGO_ENABLED=0 go build -o plugin ./plugins/mio
```

`install-repo` compila già così. Con `CGO_ENABLED=0` il resolver DNS di Go è
quello puro, che legge `/etc/resolv.conf`, `/etc/hosts` e
`/etc/nsswitch.conf`: lo script del rootfs li copia.

## Capability per plugin

Riferimenti: `pluginhost/capability.go`, `pluginhost/capability_linux.go`,
`services/plugins/capabilities.go`.

Un plugin nel rootfs gira come `nobody`, senza capability. Alcuni controlli
di rete ne hanno bisogno: ascoltare su una porta sotto la 1024 (NBNS sulla
137, per una scoperta in LAN) vuole `CAP_NET_BIND_SERVICE`, un socket raw
(ICMP, ARP) vuole `CAP_NET_RAW`. Prima l'unica strada era `PLUGIN_UID=0`,
che rende root **tutti** i plugin del server con **tutte** le capability.
Ora la capability si dà al plugin che la chiede, e a nessun altro:

1. **il plugin la dichiara** nel manifest:
   `Capabilities: []string{"CAP_NET_BIND_SERVICE"}`. Dichiarare non dà nulla;
2. **l'host la ammette**: sono concedibili solo `CAP_NET_BIND_SERVICE` e
   `CAP_NET_RAW`. Un manifest che ne chiede un'altra (`CAP_NET_ADMIN`,
   `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`…) non si installa: sono capability con
   cui si esce dal sandbox;
3. **l'amministratore la concede**, dopo l'installazione: dalla pagina
   Plugin della console («Chiede: …») o con
   `PUT /api/plugins/:id/capabilities` `{"granted":["CAP_NET_BIND_SERVICE"]}`
   (solo admin, nell'audit log). Il plugin si ricarica con la capability; se
   non parte, resta quello di prima e la concessione non si salva. Un elenco
   vuoto la revoca;
4. **l'host la applica** solo a un plugin subprocess con un rootfs, su Linux.
   Nel trampolino il bounding set perde tutte le altre capability; poi il
   plugin passa a `PLUGIN_UID` tenendo solo le concesse in permitted,
   effective e ambient (l'unico insieme che attraversa la exec senza file
   capability), e da lì `no_new_privs` e seccomp come sempre. Il trampolino
   verifica il risultato con `capget`. All'handshake, se il manifest non
   dichiara una capability concessa, il plugin si ferma.

La concessione vale per il binario a cui è stata data (il checksum
registrato): una reinstallazione, o un binario diverso allo stesso percorso,
riparte senza capability e va riapprovato.

Senza concessione il plugin gira come gli altri: deve funzionare in modo
ridotto (per esempio solo le richieste unicast) o dire nel `result` che cosa
manca, non fallire.

Il primo plugin incluso che ne chiede una è
[lan-discovery](../plugins/lan-discovery.md): `CAP_NET_BIND_SERVICE` per
l'ascolto passivo di NBT-NS sulla 137. Senza concessione le sonde unicast e
l'ascolto di LLMNR e mDNS (porte sopra la 1024) funzionano lo stesso; il
`result` dice che l'ascolto NBT-NS non è partito, e l'uscita `findings` non
c'è finché la capability non viene concessa o `nbns` non esce da
`passive_protocols`.

L'host deve avere le capability che concede: in Docker vanno aggiunte al
container (`cap_add: [NET_BIND_SERVICE]`, `NET_RAW`), altrimenti il plugin
non parte con `la capability ... non è disponibile all'host`. Docker abbassa
anche `net.ipv4.ip_unprivileged_port_start` a 0 nel netns del container: lì
la porta 137 si apre anche senza capability.

`PLUGIN_UID=0` resta per compatibilità (nmap `-O`), ma vale per tutti i
plugin: dove basta una capability, è da preferire la concessione al singolo
plugin.

## Requires e preparazione del rootfs

`Manifest.Requires` dichiara i comandi di sistema che servono al plugin. È una
dichiarazione, non un permesso di installare: l'host non installa nulla.

- Un nome semplice (`nmap`) si cerca, eseguibile, in `bin`, `sbin`,
  `usr/bin`, `usr/sbin`, `usr/local/bin`, `usr/local/sbin` del rootfs.
- Un percorso assoluto (`/opt/tool/bin/tool`) si cerca così com'è dentro il
  rootfs.
- Un nome con `/` o `..` che non sia assoluto non è mai soddisfatto.
- Se manca qualcosa il plugin non viene caricato:
  `il plugin "nmap-scan" richiede nmap, non presenti nel suo rootfs ...`.
  Senza rootfs un plugin con `Requires` non si carica mai.

Il rootfs si prepara con:

```sh
make rootfs NAME=base                           # rootfs base: /dev, /tmp, /proc, rete. Basta per un binario statico
make rootfs NAME=nmap-scan CMDS=nmap            # copia nmap, le sue librerie e i file di dati
make rootfs NAME=tools CMDS="nmap curl" DATA=/usr/share/foo
```

`scripts/plugin-rootfs.sh` crea `PLUGIN_DEPS_DIR/<nome>` (default
`plugins/deps`) con:

- `/tmp` (1777), `/dev`, `/proc` (il punto di mount);
- `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`, solo se lanciato da
  root: senza `/dev/null` un plugin che avvia processi fallisce;
- copie di `/etc/resolv.conf`, `hosts`, `nsswitch.conf`, `services`,
  `protocols`: se cambia il resolver dell'host il rootfs va rigenerato;
- ogni comando in `CMDS`, con le librerie indicate da `ldd`;
- i file di dati noti: `/usr/share/nmap` per nmap, `/usr/share/nikto` e
  `/etc/nikto` per nikto, `/usr/share/nuclei-templates` per nuclei (la
  directory che legge `nuclei-scan`);
- i percorsi in `DATA` (variabile `EXTRA_DATA` dello script), per gli
  strumenti che lo script non conosce.

Il nome del rootfs ammette lettere, cifre e `. _ @ -`, senza iniziare con un
punto, fino a 200 caratteri. Il rootfs si può anche popolare in altri modi
(`apk --root <dir> add`, l'export di un'immagine container, un tarball),
purché il risultato sia un albero autoconsistente. I file che il plugin deve
leggere vanno resi leggibili da `PLUGIN_UID`.

Il rootfs si assegna:

- all'installazione via API, con il campo `rootfs`;
- in sviluppo, automaticamente, se in `PLUGIN_DEPS_DIR` esiste una directory
  con lo stesso nome del binario in `plugins/bin` (per questo il Makefile
  compila `plugins/bin/nmap-scan` e il rootfs si chiama `nmap-scan`).

Alcuni strumenti vogliono root: il rilevamento dell'OS di nmap (`-O`) ha
bisogno di raw socket. `PLUGIN_UID=0` lascia root **tutti** i plugin nel
rootfs, con le capability di root (restano chroot, namespace, seccomp e
`no_new_privs`): è una
scelta dell'operatore, da evitare se il plugin può farne a meno.
