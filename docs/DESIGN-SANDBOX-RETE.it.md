# DISEGNO — Namespace di rete per plugin: confinamento non cooperativo

> Stato: proposta di disegno. **Non implementato.** Documento di sola analisi.
> Scope: dare a ogni esecuzione di plugin un namespace di rete la cui unica
> uscita sia il proxy netguard (o un equivalente), così che il confinamento di
> rete smetta di essere cooperativo e copra anche i plugin `raw_network`.
>
> È l'evoluzione del sandbox già indicata come questione aperta in
> [DESIGN-POLICY.md §9, "Plugin fuori da netguard"](DESIGN-POLICY.md) e tra i
> fix di S4 in [SECURITY.md](SECURITY.md) ("netns con egress controllato").

---

## 1. Stato attuale

### 1.1 Sandbox del subprocess (oggi)

Un plugin con un rootfs dedicato (`Limits.RootDir`) gira in chroot su quel
rootfs e in namespace propri di **mount, PID, IPC e UTS**:

- `pluginhost/namespace_linux.go:18-23` imposta i cloneflags:
  `CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS`.
- `pluginhost/namespace_linux.go:14-17` spiega le due assenze deliberate:
  - **niente `CLONE_NEWUSER`**: richiederebbe le mappature uid/gid e renderebbe
    impossibile il chroot da host non privilegiato (il modello attuale fa il
    chroot da root reale, non da uid mappato);
  - **niente `CLONE_NEWNET`**: «i plugin di scansione devono poter raggiungere
    la rete: isolarla renderebbe inutile uno scanner».
- Il resto del confinamento è nel trampolino (`pluginhost/exec_linux.go`):
  mount di `/proc` nel rootfs (`:100-112`), `chroot` (`:114-116`), drop a
  `PLUGIN_UID`/`PLUGIN_GID` con `no_new_privs` (`dropPrivileges`, `:171-201`),
  restringimento del bounding set e capability concesse
  (`pluginhost/capability_linux.go`), seccomp (`:150-154`).
- Il filtro seccomp (`pluginhost/seccomp_linux.go:30-57`, `:100-107`) nega al
  plugin `unshare`, `setns`, `mount`, `pivot_root`, `chroot` e il `clone(2)`
  con i flag di namespace — **incluso `CLONE_NEWNET`** (`:56-57`). Conseguenza
  fondamentale per questo disegno: **il plugin non può crearsi o entrare in un
  netns da sé**; qualunque netns deve essere predisposto dall'host *prima* che
  seccomp venga installato.

Oggi, dunque, un plugin condivide il **network namespace del container
dell'host**: `127.0.0.1`, le interfacce e le rotte sono le stesse dentro e
fuori dal rootfs.

### 1.2 Confinamento di rete attuale — cooperativo

Il controllo di rete esiste ma dipende dalla collaborazione del plugin:

- **`plugins/netguard` (SSRF guard).** `plugins/netguard/netguard.go` controlla
  l'IP *già risolto* nel `Control` del `net.Dialer` (`:104-144`): blocca sempre
  i metadata cloud (`:65-69`) e il link-local (`:72-75`), e con
  `NETGUARD_BLOCK_PRIVATE=1` anche loopback e reti private (`:77-101`). Funziona
  **solo per i plugin che usano il Dialer/Transport di netguard** (`http`,
  `notify`, `reach`, `llm-router`).

- **Proxy netguard per esecuzione** (`pluginhost/netproxy.go`,
  `plugins/netguard/proxy.go`). Per un plugin che dichiara
  `Manifest.NetguardProxy` (`plugincontract/contract.go:170-176`), l'host avvia
  per la durata della chiamata un proxy HTTP su `127.0.0.1` con credenziale
  casuale e ne passa la URL in `Input.Proxy` (`pluginhost/registry.go:259-266`).
  Il plugin la gira allo strumento esterno via `HTTP_PROXY`/`HTTPS_PROXY`
  (`ProxyEnv`, `proxy.go:229-238`). È **cooperativo per costruzione**
  (`proxy.go:20-25`, `netproxy.go:12-24`):
  - il plugin **non ha un netns suo**, quindi `127.0.0.1` è lo stesso dentro e
    fuori dal rootfs ed è così che lo strumento raggiunge il proxy;
  - uno strumento che ignora le variabili di proxy, o una connessione **non
    HTTP** (template "network" di nuclei, DNS, qualunque UDP o socket raw), esce
    **senza passare dal proxy**;
  - le connessioni verso `localhost`/`127.0.0.1` non passano mai dal proxy (è
    una regola della libreria standard di Go).

- **Ambiti del team (policy, passi 6/6b).** Con un team in `applica`, l'host
  passa gli ambiti autorizzati in `Input.NetScope`
  (`plugincontract/contract.go:389-415`); l'SDK li applica dentro il Dialer e il
  proxy li applica a CONNECT/forward (`proxy.go:78-84`, `OpzioniProxy.Ambito`).
  Anche questo vive dentro netguard: un plugin che fa rete fuori da netguard non
  è toccato.

### 1.3 I plugin `raw_network` non passano da netguard

I plugin che aprono socket da sé sono dichiarati `RawNetwork`
(`plugincontract/contract.go:178-188`) e **non sono coperti** né da netguard né
dal proxy. Gli ambiti dell'esecuzione non valgono per le loro connessioni:

- `nmap-scan` (`plugins/nmapscan/main.go:77,80,84`): `Requires: ["nmap"]`,
  `RawNetwork: true`. nmap apre i socket da sé e non parla HTTP.
- `lan-discovery` (`plugins/landiscovery/main.go:93,105-116`): sonde **UDP** a
  NBNS (137), mDNS (5353), SSDP (1900), WS-Discovery (3702) con `net.ListenUDP`;
  chiede `CAP_NET_BIND_SERVICE` per la 137. `RawNetwork: true`.
- `hello-scan` (`plugins/hello_scan/main.go:49-52`): `net.DialTimeout` diretto,
  `RawNetwork: true`.
- `nuclei-scan`: usa il proxy ma i template "network" escono comunque fuori.

Oggi la policy li copre **solo** con il **controllo preventivo dei bersagli**
(`services/policy/bersagli.go`, ambiti dei passi 6/6b): in `applica` il nodo
parte solo se tutti i bersagli dichiarati stanno negli ambiti, la raccolta è
completa e non ci sono valori ambigui; altrimenti è negato
(`pluginhost/registry.go:248-255`, regola `bersagli:fuori-da-netguard`). È un
controllo **statico e pre-esecuzione**: non ferma un redirect, un DNS che cambia
risposta, un bersaglio deciso a runtime dentro lo strumento, né un plugin
malevolo che ignora i bersagli. Limite noto e documentato in
[DESIGN-POLICY.md §9](DESIGN-POLICY.md) e in [SECURITY.md](SECURITY.md) (S8).

### 1.4 Come gira l'host in Docker (privilegi reali)

`docker-compose.yml:56-78`: il server è **root nel container** ma con
`cap_drop: ALL` e solo `cap_add`:

| Capability | A cosa serve (`docker-compose.yml:58-63`) |
|---|---|
| `SYS_ADMIN` | namespace mount/PID/IPC/UTS, mount di `/proc`, cgroup scrivibile |
| `SYS_CHROOT` | `chroot` nel rootfs |
| `SETUID` / `SETGID` | passaggio a `PLUGIN_UID`/`PLUGIN_GID` (nobody) |
| `KILL` | terminare i plugin, che girano con un altro uid |

- **`NET_ADMIN` e `NET_RAW` NON ci sono** (`docker-compose.yml:67-68`, i due
  `cap_add` sono commentati, da abilitare solo se un amministratore concede la
  capability a un plugin). `entrypoint.sh:174-187` verifica all'avvio solo
  `SETGID SETUID KILL SYS_CHROOT SYS_ADMIN`; non pretende `NET_ADMIN`.
- `security_opt: no-new-privileges:true`, `apparmor:unconfined`,
  `cgroup: private` (`docker-compose.yml:69-78`).
- `PLUGIN_*`: `PLUGIN_MEMORY_MB`/`PLUGIN_CPU_SECONDS`/`PLUGIN_FILE_SIZE_MB`,
  `PLUGIN_MAX_PIDS`, `PLUGIN_CGROUP_PARENT`, `PLUGIN_SECCOMP`
  (`pluginhost/sandbox.go:131-151`); `PLUGIN_NETGUARD_PROXY` spegne il proxy
  (`pluginhost/netproxy.go:30-39`); `PLUGIN_ALLOW_UNSANDBOXED` ammette plugin
  senza rootfs (`services/plugins/service.go:96-119`, solo sviluppo).
- **DNS nel container**: con `docker compose` il resolver è l'embedded Docker
  `127.0.0.11`; `entrypoint.sh:253-268` copia `resolv.conf`/`hosts` dentro ogni
  rootfs a ogni avvio. Questo indirizzo **vive nel netns del container**: in un
  netns separato non è raggiungibile (vedi §5).

> **Nota per chi lavora da macOS.** Namespace, netns, veth, `nft`, `/dev/net/tun`
> e seccomp **non esistono/non sono verificabili su macOS**: lì i cloneflags
> sono no-op (`namespace_other.go`), rlimit e seccomp pure. Ogni opzione di
> questo disegno **va provata in Linux/Docker** (CI o host Linux), non sul Mac di
> sviluppo.

---

## 2. Requisiti e vincoli

### 2.1 Privilegi necessari

| Operazione | Privilegio | L'host ce l'ha oggi? |
|---|---|---|
| Creare un netns (`CLONE_NEWNET` o `unshare`) | `CAP_SYS_ADMIN` | **Sì** |
| Entrare in un netns (`setns`) | `CAP_SYS_ADMIN` | **Sì** |
| Portare `lo` UP nel netns, creare/configurare `veth`, assegnare IP, rotte | `CAP_NET_ADMIN` | **No** |
| Scrivere regole `nft`/`iptables` (REDIRECT/TPROXY/NAT) nel netns | `CAP_NET_ADMIN` | **No** |
| `TPROXY` (`IP_TRANSPARENT`) | `CAP_NET_ADMIN` (+ `CAP_NET_RAW` per bind non-local) | **No** |
| tap `slirp4netns`/`pasta` | `/dev/net/tun` nel container | **No** (non esposto) |
| Socket raw / SYN scan / `-O` di nmap dentro il netns | `CAP_NET_RAW` | **No** |

**Conclusione sui privilegi.** Qualunque approccio che dia connettività a un
netns separato richiede **`CAP_NET_ADMIN`** — perfino per la sola attivazione di
`lo` serve `CAP_NET_ADMIN`. L'unico modo per avere `CAP_NET_ADMIN` *dentro il
netns* **senza** un privilegio reale è usare un **user namespace**
(`CLONE_NEWUSER`), che però il modello attuale evita apposta per poter fare il
chroot (`namespace_linux.go:14`). Da qui il bivio principale (§4).

### 2.2 Cosa serve nel container e impatto sul modello "host non privilegiato"

- **Aggiungere `CAP_NET_ADMIN`** al `cap_add` del container. Marginalmente è un
  costo contenuto: il container **ha già `CAP_SYS_ADMIN`**, strettamente più
  potente; `NET_ADMIN` non allarga la superficie oltre ciò che `SYS_ADMIN` già
  consente. Ma rompe il messaggio «il server ha solo le capability di sandbox» e
  va documentato in `DOCKER.md`/`MESSA-IN-PRODUZIONE.md`.
- **`/dev/net/tun`** serve solo alle opzioni userspace (slirp/pasta): è un
  device aggiuntivo da esporre (`devices:` in compose) — ulteriore deroga.
- In entrambi i casi il modello resta **no `--privileged`**: si aggiunge una
  capability mirata, non il privilegio pieno.

### 2.3 Impatto su chroot e user namespace

- Il netns va predisposto **dall'host prima della exec del plugin**, perché
  seccomp (`seccomp_linux.go:56-57`) nega al plugin `CLONE_NEWNET`/`unshare`.
  Il punto naturale è: `CLONE_NEWNET` nei cloneflags (`namespace_linux.go`) per
  il trampolino, poi — *ancora da root, nel trampolino, prima di
  `dropPrivileges`* — configurazione del netns (lo/veth/nft) e solo dopo chroot,
  drop e seccomp come oggi (`exec_linux.go:114-154`).
- **Se si adottasse `CLONE_NEWUSER`** (per avere `NET_ADMIN`-nel-netns gratis e
  far girare slirp/pasta "rootless"), **salta il chroot attuale**: servirebbero
  uid/gid map e il passaggio da `chroot` a `pivot_root` dentro lo user ns. È un
  rifacimento del sandbox, non un'aggiunta — da valutare a parte.
- Il netns **non deve interferire** con mount/PID/IPC/UTS già presenti: è
  ortogonale, si aggiunge solo un flag e una fase di setup.

### 2.4 Non verificabile su macOS

Ribadito: l'intera feature è Linux-only e **va testata in Docker/Linux** (vedi
§4.3). Su macOS resta il comportamento attuale (netns no-op).

---

## 3. Opzioni di implementazione

Per ciascuna: come si forza l'uscita dal solo proxy, impatto su RAW/UDP,
privilegi, complessità, verificabilità.

> **Premessa sul "costo RAW" per nmap.** `nmap-scan` gira come `nobody`
> **senza `CAP_NET_RAW`**: già oggi nmap ripiega sul **connect scan (`-sT`)**,
> non fa SYN (`-sS`) e salta `-O`. Quindi "confinare nmap via proxy" **non toglie
> il SYN scan — che nmap non fa comunque oggi**; toglie semmai lo **UDP scan
> (`-sU`)** e la host-discovery raw. Il vero plugin che perde tutto con il solo
> proxy è **`lan-discovery`** (UDP è la sua ragione d'essere) e un eventuale
> futuro plugin con `CAP_NET_RAW`.

### Opzione (a) — veth pair + `nft` transparent proxy nel netns

L'host crea per ogni esecuzione un netns, una coppia `veth` (un capo nel netns
del container, uno nel netns del plugin), assegna un /30, imposta la rotta di
default e installa in `nft` dentro il netns: **REDIRECT/TPROXY di tutto il TCP**
verso un listener trasparente che l'host tiene sul capo veth lato container, il
quale ricava la destinazione originale (`SO_ORIGINAL_DST`) e la riapre con il
Dialer di netguard; **DNS UDP:53** verso un forwarder controllato; **tutto il
resto (altro UDP, raw) DROP**.

- **Uscita solo-proxy**: garantita a livello L3/L4 — anche un socket raw non ha
  dove andare (rotta assente + `nft DROP`), il TCP è intercettato comunque.
  Non cooperativo.
- **RAW/UDP**: SYN scan e pacchetti raw **droppati**; UDP scan **droppato**;
  connect-scan TCP **funziona** via transparent proxy. `nmap -sS/-sU/-O` KO,
  `nmap -sT` OK; `lan-discovery` (UDP) **KO**; `hello-scan` (TCP) OK;
  `nuclei-scan` HTTP OK, template network KO.
- **Privilegi**: `CAP_NET_ADMIN` (veth, nft, TPROXY). Niente `/dev/net/tun`.
- **Complessità**: **alta** — ciclo di vita netns+veth per esecuzione, regole
  `nft`, nuovo **listener trasparente L4** con `SO_ORIGINAL_DST` (codice nuovo,
  diverso dal proxy HTTP esistente), forwarder DNS.
- **Verificabilità**: solo Linux/Docker.

### Opzione (b) — rete userspace (`slirp4netns` / `pasta`)

Netns con solo loopback; l'host lancia `slirp4netns`/`pasta` agganciato al
netns, che fa da stack TCP/IP userspace e NAT verso l'esterno attraverso un tap.
Per **forzare netguard** non basta slirp (fa egress, non applica le regole): si
punta la rotta di default del netns all'IP dove ascolta un transparent proxy,
oppure si combina con `nft REDIRECT` come in (a).

- **Uscita solo-proxy**: slirp **da solo NON la garantisce** (dà connettività,
  non enforcement). Va combinato con l'intercettazione → di fatto (a) con stack
  userspace al posto di veth.
- **RAW/UDP**: slirp/pasta inoltrano TCP e **UDP** (e emulano ICMP echo), ma
  **non i socket raw**: lo UDP di `lan-discovery` **potrebbe funzionare** se non
  lo si forza a HTTP, ma SYN/raw restano KO. L'enforcement netguard sullo UDP
  non è nativo.
- **Privilegi**: niente `CAP_NET_ADMIN` reale **solo** dentro uno user
  namespace (altrimenti serve comunque); richiede **`/dev/net/tun`**.
- **Complessità**: **alta** — dipendenza esterna da impacchettare nel container,
  processo supervisore per esecuzione, enforcement ancora da aggiungere.
- **Verificabilità**: solo Linux/Docker; comportamento di slirp va validato.

### Opzione (c) — netns con solo loopback + proxy legato al netns del plugin

L'host crea un netns con solo `lo` (UP), **nessuna rotta verso l'esterno**.
L'unica uscita è il **proxy netguard fatto ascoltare dentro il netns del
plugin**: l'host (ha `CAP_SYS_ADMIN`) fa `setns` nel netns, apre il listener su
`127.0.0.1:<porta>`, torna nel proprio netns; l'fd di ascolto resta legato al
netns del plugin. Il proxy accetta dal netns del plugin e **dialoga verso
l'esterno dal netns del container** (con il Dialer di netguard). Il plugin
riceve `HTTP_PROXY=http://.../127.0.0.1:<porta>` come oggi
(`Input.Proxy`/`ProxyEnv`). In alternativa al listener TCP, un **socket unix
bind-montato** nel mount ns del plugin (ma pochi strumenti sanno usare un proxy
su unix socket).

- **Uscita solo-proxy**: **massima** — non esiste alcuna rotta; qualunque cosa
  che non sia il proxy non ha dove andare. Non cooperativo per costruzione.
- **RAW/UDP**: **tutto ciò che non è il proxy è morto** (nessuna rotta): SYN,
  UDP, raw, ICMP → falliscono. Solo HTTP/HTTPS via proxy (connect TCP). `nmap`
  solo `-sT` via proxy; `lan-discovery` **KO**; `hello-scan` TCP solo se instradato
  al proxy; template network KO.
- **Privilegi**: `CAP_SYS_ADMIN` (già presente) per netns+`setns`+bind — **ma
  portare `lo` UP richiede `CAP_NET_ADMIN`**. Quindi: `CAP_NET_ADMIN` serve
  almeno una volta per `lo up`; niente veth, niente nft, niente `/dev/net/tun`.
- **Complessità**: **media** — netns + `setns` per bind del listener nel netns;
  nessuna regola di firewall; riuso del proxy HTTP esistente. Il DNS va risolto
  via proxy (CONNECT con hostname) o con un forwarder su `lo`.
- **Verificabilità**: solo Linux/Docker.

### Opzione (d) — ibrido: proxy per i non-raw, netns con `nft`-per-ambito per gli scanner

- Plugin **non-`raw_network`** (`http`, `notify`, `llm-router`, `reach`,
  `container-scan`, `nuclei-scan` HTTP): opzione **(c)** — netns con uscita solo
  proxy. È il confinamento più forte e non tocca le loro capacità (sono già
  HTTP).
- Plugin **`raw_network` di scanning legittimo** (`nmap-scan`,
  `lan-discovery`): netns **con connettività reale** (veth + NAT), ma con regole
  `nft` che **consentono solo i bersagli autorizzati** — l'**ambito del team
  tradotto in un `nft set`** (named set IP/porta derivato da
  `services/policy/bersagli.go`), tutto il resto DROP. Così nmap conserva anche
  SYN/UDP (se gli si concede `CAP_NET_RAW`) e `lan-discovery` conserva lo UDP,
  ma **nessuna connessione può uscire fuori dall'ambito** — il confinamento
  diventa non cooperativo pur **senza passare dal proxy**.

- **Uscita solo-ambito**: enforcement a L3/L4 via `nft`, equivalente non
  cooperativo del controllo preventivo dei bersagli (ma applicato ai pacchetti,
  non alla config).
- **RAW/UDP**: **conservati** per gli scanner (SYN/UDP/raw ok verso gli ambiti);
  bloccati fuori ambito. È l'unica opzione che **non degrada nmap/lan-discovery**.
- **Privilegi**: `CAP_NET_ADMIN` (veth, nft, NAT); `CAP_NET_RAW` per i soli
  plugin che già lo chiedono, invariato rispetto a oggi.
- **Complessità**: **la più alta** — due percorsi di sandbox, traduzione
  ambito→`nft set`, gestione DNS/nomi risolti a runtime (gli ambiti sono per
  nome, `nft` lavora su IP: vedi §5), ricostruzione del set a ogni esecuzione.
- **Verificabilità**: solo Linux/Docker.

### Confronto sintetico

| | Uscita forzata | nmap | lan-discovery (UDP) | Privilegi extra | Complessità |
|---|---|---|---|---|---|
| (a) veth+nft→proxy | Sì (L3/L4) | solo `-sT` | **KO** | `NET_ADMIN` | Alta |
| (b) slirp/pasta | No da solo | solo `-sT`\* | forse via NAT\* | `/dev/net/tun`(+userns) | Alta |
| (c) lo-only + proxy | Sì (nessuna rotta) | solo `-sT` | **KO** | `NET_ADMIN` (lo up) | Media |
| (d) ibrido (c)+nft-ambito | Sì | pieno\*\* | **OK** (verso ambito) | `NET_ADMIN` (+`NET_RAW` dove già concesso) | Max |

\* enforcement netguard non nativo. \*\* pieno solo se gli si concede `CAP_NET_RAW`;
altrimenti resta `-sT` come oggi, ma confinato all'ambito.

---

## 4. Raccomandazione e piano a fasi

### 4.1 Raccomandazione

**Adottare l'ibrido (d), costruito sopra (c).**

- Per **tutti i plugin non-`raw_network`** l'uscita è il **solo proxy** in un
  **netns loopback-only (c)**: massimo confinamento, riuso del proxy HTTP
  esistente, nessuna perdita di funzionalità (sono già HTTP).
- Per i **plugin di scanning `raw_network`** (nmap, lan-discovery) non usare il
  proxy — ne degraderebbe le capacità — ma un **netns con `nft` che consente
  solo gli ambiti autorizzati**: confinamento non cooperativo che **preserva
  SYN/UDP/raw verso i bersagli** e li blocca fuori.
- Il compromesso va reso esplicito e configurabile per plugin (§4.2): chi
  preferisce il confinamento più semplice può forzare anche gli scanner sul
  proxy (perdendo UDP), chi vuole scanning pieno usa il ramo `nft`-per-ambito.

Motivazione: (c) da sola rompe `lan-discovery` e lo UDP scan; (a) aggiunge un
transparent proxy L4 nuovo senza vantaggi su (c) per i non-raw; (b) aggiunge una
dipendenza esterna e `/dev/net/tun` senza dare enforcement. (d) è l'unica che
chiude il buco `raw_network` **senza** spegnere gli scanner, al prezzo di più
codice — accettabile perché incrementale su (c).

### 4.2 Flag di rollout

- **`PLUGIN_NETNS`** (globale): `off` (default iniziale → comportamento
  attuale, netns condiviso), `on` (abilita il netns per esecuzione). Fallback
  automatico a `off` con log se mancano `CAP_NET_ADMIN`/kernel non adatto (come
  `entrypoint.sh` fa oggi per il cgroup, `:243-248`).
- **Interruttore per-plugin** (manifest + override amministratore): un plugin
  non-raw usa il ramo (c); un plugin `raw_network` sceglie tra
  `netns=proxy` (forza proxy, perde UDP) e `netns=ambito` (ramo `nft`,
  default per gli scanner). Legato come le capability al checksum del binario
  (`pluginhost/registry.go:45-48`, `Binario`).
- La verifica delle capability in `entrypoint.sh:174-187` va estesa a
  `NET_ADMIN` **solo** quando `PLUGIN_NETNS=on`.

### 4.3 Fasi

1. **Fondamenta (c), dietro flag.** `CLONE_NEWNET` nei cloneflags quando
   `PLUGIN_NETNS=on`; setup del netns nel trampolino prima di chroot/drop/seccomp
   (`exec_linux.go`); `lo up`; proxy netguard fatto ascoltare nel netns del
   plugin via `setns`. DNS risolto dal proxy (CONNECT). Applicato **solo ai
   plugin non-raw**; i `raw_network` restano sul comportamento attuale finché la
   fase 3 non è pronta.
2. **DNS/edge nel netns.** Forwarder DNS su `lo` o risoluzione via proxy;
   gestione IPv6/MTU; pulizia netns (§5). Verifica in CI Linux.
3. **Ramo (d) per gli scanner.** Netns con veth+NAT; traduttore
   ambito→`nft set` da `services/policy/bersagli.go`; percorso per nmap/lan-discovery.
4. **Default on.** Dopo un periodo in `registra`/opt-in, portare `PLUGIN_NETNS`
   a `on` di default nell'immagine, con fallback.

### 4.4 Verifica in CI / Docker-Linux

- Smoke test in container (sul modello di `scripts/docker-smoke.sh` e del
  servizio `web` di `docker-compose.yml:145-149`): un plugin che prova a uscire
  **fuori** dal proxy/ambito deve **fallire** (nessuna rotta / `nft DROP`), uno
  che passa dal proxy deve riuscire.
- Test che un socket raw/UDP dentro il netns non raggiunge nulla (ramo c).
- Test che nmap/lan-discovery raggiungono un bersaglio **in** ambito e non uno
  **fuori** (ramo d).
- Test di non-regressione: con `PLUGIN_NETNS=off` tutto resta come oggi.
- Tutto gira **in Linux/Docker in CI**, non su macOS.

---

## 5. Rischi, casi limite, cosa resta fuori

- **DNS dentro il netns.** Con compose il resolver è `127.0.0.11`, che vive nel
  netns del container e **non è raggiungibile** da un netns separato
  (`entrypoint.sh:253-268`). Ramo (c): gli strumenti **non devono risolvere da
  sé** — gli HTTP tool che fanno CONNECT passano il nome al proxy, che risolve
  lato container; chi risolve da solo (trivy, nmap) ha bisogno di un **forwarder
  DNS su `lo`** o di `resolv.conf` che punti al gateway (ramo d). Da decidere.
- **Risoluzione e ambiti per nome.** Gli ambiti del team sono **per nome**, non
  per IP ([DESIGN-POLICY.md §9, "DNS"](DESIGN-POLICY.md)): `nft` lavora su IP.
  Tradurre nome→IP a runtime riapre il rischio DNS-rebinding che netguard oggi
  chiude controllando l'IP risolto alla connect. Nel ramo (d) va gestito
  (risoluzione al setup + rinfresco, o restare su netguard per i nomi).
- **IPv6.** Un netns nuovo non ha IPv6 se non configurato: bene per bloccare
  `fd00:ec2::254` (metadata v6), ma i bersagli IPv6 legittimi richiedono
  configurazione esplicita (indirizzi, rotte, `nft` v6).
- **MTU.** veth e tap possono avere MTU diverso dall'interfaccia del container
  (path MTU, overlay Docker): MTU errato = connessioni che si piantano su
  pacchetti grandi. Allineare al container.
- **Prestazioni.** Setup/teardown di un netns per esecuzione costa (creazione,
  `setns`, configurazione): accettabile per nodi che durano secondi, da misurare
  per workflow con molte iterazioni. Lo stack userspace (b) aggiunge overhead per
  byte; il transparent proxy (a) aggiunge un hop.
- **Pulizia dei netns a fine esecuzione o su crash.** Usare un **netns anonimo
  legato al processo** (creato via `CLONE_NEWNET`): sparisce da solo quando
  l'ultimo processo esce — niente leak su crash. Evitare netns *nominati*
  (`/run/netns/...`) che vanno rimossi a mano. Il capo `veth` lato container e le
  regole `nft` del ramo (d) **vanno invece rimossi esplicitamente**: serve un
  teardown idempotente anche sul percorso di kill (`subprocess_runner.go:574-596`,
  `kill`), coordinato con il cgroup già gestito lì (`registry`/`attachCgroup`).
- **Fallback e fail-closed.** Se il netns non si prepara, oggi il plugin con
  rootfs **non parte** se mancano i privilegi (`subprocess_runner.go:366-372`):
  con `PLUGIN_NETNS=on` va deciso se **fallire** (fail-closed, coerente con la
  sicurezza) o **ripiegare** sul comportamento attuale con un log (come il
  cgroup). Raccomandato: fail-closed per i plugin marcati "richiede netns",
  fallback con avviso altrimenti.

### Cosa resta fuori (non obiettivi di questo disegno)

- Confinamento di rete **fuori da Linux** (macOS/Windows): resta no-op.
- Riscrittura del sandbox verso **user namespace + `pivot_root`** (serve se si
  vuole `NET_ADMIN`-nel-netns senza capability reale): è un progetto a sé (§2.3).
- Rate limiting / shaping del traffico dei plugin.
- Il **proxy aziendale obbligatorio** concatenato (oggi gestito spegnendo il
  proxy netguard, `netproxy.go:26-29`): l'interazione con il netns è da definire.
- Plugin **senza rootfs** (`PLUGIN_ALLOW_UNSANDBOXED`): fuori perimetro, come già
  oggi girano senza isolamento forte.

---

*Riferimenti principali citati:* `pluginhost/namespace_linux.go`,
`exec_linux.go`, `seccomp_linux.go`, `sandbox.go`, `capability.go`,
`capability_linux.go`, `netproxy.go`, `registry.go`, `subprocess_runner.go`;
`plugins/netguard/{netguard,proxy}.go`; `plugincontract/contract.go`;
`plugins/{nmapscan,landiscovery,hello_scan}/main.go`; `docker-compose.yml`,
`docker/entrypoint.sh`; `docs/DESIGN-POLICY.md §9`, `docs/SECURITY.md` (S4, S8).
