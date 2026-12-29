# fp-likelihood

Categoria `transform`, binario `fp-likelihood` (`plugins/fplikelihood`),
runtime subprocess. Non richiede comandi di sistema: serve l'accesso HTTPS a
`security-tracker.debian.org` (Debian), ad `api.osv.dev` (Ubuntu) e a
`security.access.redhat.com` (Red Hat), solo per le distribuzioni degli host
valutati. Basta un rootfs base.

## Cosa fa

Stima quanto è probabile che una vulnerabilità trovata a monte sia un **falso
positivo da backport** e, quando lo è, **propone** il triage. Non sopprime
nulla.

Il caso tipico: [cve-lookup](cve-lookup.md) legge da nmap "OpenSSH 9.2p1" e
riporta le CVE della 9.2p1 upstream. Debian 12 però ha corretto
CVE-2024-6387 nel pacchetto `1:9.2p1-2+deb12u3`, senza cambiare la versione
upstream: lo scanner, che guarda la versione, non può saperlo. fp-likelihood
lo chiede alla distribuzione dell'host:

| Distribuzione | Fonte | Come |
|---|---|---|
| Debian | [security tracker](https://security-tracker.debian.org/tracker/data/json), bundle JSON di tutte le CVE | Un download per tutte le CVE che mancano dalla cache, letto in streaming un pacchetto alla volta (≤ 512 MiB). Solo le release stabili (9-14), non `sid` |
| Ubuntu | record OSV di Canonical (`UBUNTU-CVE-…`) su osv.dev | Un record per CVE (≤ 4 MiB), anche le correzioni di Ubuntu Pro (ESM) |
| Red Hat, Rocky, AlmaLinux | [VEX CSAF](https://security.access.redhat.com/data/csaf/v2/vex/) per CVE | Un file per CVE (≤ 64 MiB: quelli del kernel sono grandi), stato per major di RHEL e per flusso (principale, EUS, AUS) |

Per ogni finding il plugin ricostruisce il **contesto** (distribuzione e
release dell'host, pacchetto sorgente, versione installata), in ordine di
fiducia:

1. le **evidenze** del finding: `package`, `version` ed `ecosystem` di
   `package-vuln` ([osv-lookup](osv-lookup.md), [container-scan](container-scan.md));
2. l'**inventario** dei pacchetti sulla porta `packages`
   ([ssh-host-inventory](ssh-host-inventory.md) con `osv_names: source`,
   [package-inventory](package-inventory.md)): ecosistema (`Debian:12`,
   `Ubuntu:22.04:LTS`) e versione del pacchetto sorgente; per RHEL la release
   si ricava dal dist tag (`.el9_4`);
3. la **config** `assets`, per gli host senza inventario;
4. il **banner** del servizio sulla stessa porta (porta `services`, da
   [nmap-scan](nmap-scan.md) o [banner-grab](banner-grab.md)): solo dove il
   pacchetto scrive la propria revisione, come l'OpenSSH di Debian
   (`OpenSSH_9.2p1 Debian-2+deb12u3`) e di Ubuntu
   (`OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`). `Apache/2.4.57 (Debian)` non ha
   revisione e non dà indizi.

Il pacchetto, se le evidenze non lo dicono, viene dal CPE (`vendor:product`)
o dal prodotto di nmap con una tabella interna dei servizi più comuni
(openssh, apache2/httpd, nginx, openssl, bind9, postfix, exim4, dovecot,
samba, vsftpd, proftpd, squid, haproxy, sudo, curl, glibc, kernel…), estesa
con `products`.

Poi confronta la versione installata con lo stato della fonte, con il
confronto **esatto** della famiglia (dpkg secondo la Debian Policy, rpmvercmp
con tilde e caret):

| Esito | Quando | Probabilità di falso positivo |
|---|---|---|
| `not-affected` | la distribuzione dice che il pacchetto della release non è mai stato vulnerabile (Debian `fixed_version: 0`, Red Hat `known_not_affected`) | 0,95; 0,85 se il pacchetto viene dal nome del prodotto |
| `fixed` | versione installata ≥ versione corretta dalla distribuzione | 0,9 dall'inventario o dalle evidenze; 0,75 dal banner |
| `affected` | versione precedente alla correzione, o pacchetto vulnerabile senza correzione | 0,05 |
| `unknown` | manca qualcosa: distribuzione, release, pacchetto, versione, record della fonte, o la CVE è in analisi | — |

La scala è fissa e documentata, non una statistica: parte dalla forza
dell'esito e scende di 0,05 per ogni passaggio dedotto invece che osservato
(release dal dist tag, epoca della versione presa da quella corretta,
distribuzione ricostruita da RHEL come Rocky e AlmaLinux). Con la versione dal
banner la riduzione è una sola. Un finding con più CVE (un plugin di Nessus
da [scanner-import](scanner-import.md)) è un falso positivo solo se lo è per
**tutte**: una sola CVE confermata o non valutabile basta a non proporlo.

Per Red Hat la versione corretta si sceglie nel **flusso** dell'host: un
pacchetto `8.7p1-30.el9_2.4` (EUS 9.2) si confronta con la correzione EUS
9.2, non con quella del flusso principale. Senza un flusso corrispondente si
usa la versione corretta più alta, la scelta prudente.

### Perché solo una proposta

Togliere un finding dalla lista dei nodi a valle, o segnarlo da solo come
falso positivo, potrebbe nascondere un vero positivo alle notifiche: un
banner si può cambiare, un pacchetto aggiornato non vuol dire un processo
riavviato. E un plugin non vede né imposta il triage
([03-findings.md](../plugin-dev/03-findings.md#il-triage)). Per questo:

- il plugin **non ha** un'uscita con i finding filtrati né regole per
  [finding-filter](finding-filter.md); i nodi di notifica vanno collegati
  allo scanner, come sempre;
- le proposte escono sulla porta `proposals` e come finding **info** di kind
  `fp-candidate`, con l'impronta del finding d'origine: una persona le
  verifica e, se d'accordo, applica il triage `false_positive` dalla pagina
  «Finding» (o in blocco con `POST /api/findings/triage`), con il motivo
  proposto;
- il finding d'origine resta dello scanner, con la sua gravità e le sue
  notifiche.

### Cache

I dati ridotti di ogni CVE (pacchetto → release → stato) restano in cache nel
processo e nello **stato persistente del nodo** per `cache_ttl_minutes`: il
bundle di Debian si riscarica solo quando compare una CVE nuova o la cache
scade. Se una fonte non risponde, una copia in cache di meno di 30 giorni
vale come ripiego, con un avviso nel `summary`. Lo stato tiene le voci delle
CVE dell'ultimo run, entro 200 KiB.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `sources` | lista | tutte | `debian`, `ubuntu`, `redhat`. Red Hat vale anche per Rocky e AlmaLinux |
| `kinds` | lista | `cve`, `package-vuln`, `scanner-vuln` | Kind da valutare. I kind derivati (`risk`, `ssvc`, `fp-candidate`…) sono rifiutati |
| `assets` | lista JSON o testo | — | `[{"asset": "10.0.1.*", "distro": "ubuntu:22.04"}]`: distribuzione degli host senza inventario. `distro` è `debian:<n>`, `ubuntu:<aa.mm>`, `rhel:<n>` (o `redhat:`), `rocky:<n>`, `almalinux:<n>`; senza release vale la famiglia e la release si cerca nel banner. Vince il glob più specifico; al massimo 500 |
| `products` | oggetto | — | `{"php:php": "php8.2"}`: prodotto (vendor:product del CPE o prodotto di nmap in minuscolo) → pacchetto sorgente, per i prodotti che la tabella interna non conosce. Al massimo 200 |
| `min_likelihood` | numero | 0.8 | 0,5–0,99. Probabilità minima per proporre |
| `use_banners` | booleano | true | Usa la revisione del pacchetto nei banner |
| `require_packages` | booleano | false | Senza la porta `packages` il nodo non emette `findings` |
| `expected_inputs` | intero | 1 | 0–3. Sotto questo numero di ingressi di finding arrivati il nodo non emette `findings` |
| `max_cves` | intero | 500 | 1–5000. CVE distinte da chiedere alle fonti; oltre, il controllo non è completo |
| `cache_ttl_minutes` | intero | 1440 | 1–10080 |
| `timeout_ms` | intero | 300000 | 1000–900000. Il primo download del bundle di Debian può richiedere un minuto |

I campi sconosciuti e i valori fuori scala sono un errore.
`FP_LIKELIHOOD_DEBIAN_URL`, `FP_LIKELIHOOD_UBUNTU_URL` e
`FP_LIKELIHOOD_REDHAT_URL` sostituiscono le URL delle fonti (test, mirror
interno dell'operatore): non sono nella config del nodo, dove permetterebbero
a chi modifica un workflow di dirottare le richieste.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| `findings` (ingresso) | `findings` | Obbligatoria: i finding con CVE. Accetta liste di liste (`collect`) e l'oggetto di `merge` |
| `findings_b`, `findings_c` (ingresso) | `findings` | Altri rami (vedi `expected_inputs`) |
| `packages` (ingresso) | `inventory` | Facoltativa: l'uscita `packages` di ssh-host-inventory o package-inventory, anche come lista di inventari (collect). Le righe senza host si scartano |
| `services` (ingresso) | `any` | Facoltativa: `services` o `result` di nmap-scan, le righe di banner-grab |
| `proposals` | `any` | Una proposta per finding sopra `min_likelihood`: `fingerprint`, `asset`, `kind`, `key`, `severity`, `proposed_state` (`false_positive`), `reason` (≤ 900 caratteri, pronto per il triage), `likelihood`, `confidence`, `verdict`, `source`, `distro`, `references` |
| `assessments` | `any` | Una riga per finding valutato, dalla probabilità più alta: esito, probabilità, confidenza (`alta`, `media`, `bassa`), motivo, distribuzione e sua origine, pacchetto, versione installata e sua origine, versione corretta, esito di ogni CVE (`per_cve`), `proposed` |
| `findings` | `findings` | I finding `fp-candidate`, uno per proposta. Assente se una fonte non ha risposto senza una copia in cache, oltre `max_cves`, con meno ingressi di `expected_inputs`, o senza inventario con `require_packages` |
| `summary` | `any` | `findings_in`, `evaluated`, `without_cve`, `other_kinds`, `verdicts`, `proposals`, `cves`, `cves_over_limit`, `sources` (per fonte: CVE, dalla rete, dalla cache, copie vecchie, errori), `requests`, `inventory_hosts`, `service_hosts`, `warnings` |

La UI mostra la tabella di `assessments`.

## Finding

Un finding derivato per proposta:

| Campo | Valore |
|---|---|
| `kind` | `fp-candidate` |
| `asset` | quello del finding d'origine |
| `key` | `<kind>/<key>` del finding d'origine, es. `cve/CVE-2024-6387`; `<kind>/<impronta>` se più lungo di 400 caratteri |
| `severity` | sempre `info` |
| `title` | `Probabile falso positivo (corretto dalla distribuzione): cve CVE-2024-6387` |
| `detail` | il motivo, con fonte e versioni, e l'impronta del finding d'origine |
| `port`, `protocol` | quelli del finding d'origine |
| `evidence` | `origin_fingerprint`, `members`, `origin_kind`, `origin_key`, `origin_severity`, `verdict`, `likelihood`, `confidence`, `cves`, `distro`, `distro_source`, `package`, `installed`, `version_source`, `source`, `proposed_triage`, `proposed_reason`, `per_cve` |
| `references` | la pagina della CVE presso la distribuzione |

È il primo dei [quattro modelli](../plugin-dev/03-findings.md#i-quattro-modelli):
kind derivato, i finding d'origine restano dello scanner. Il titolo non
contiene la probabilità. Il finding si risolve quando la proposta non vale più
(il finding d'origine sparisce, la fonte cambia idea) in un run completo.

Il plugin non vede il triage: un finding d'origine già segnato come falso
positivo continua ad avere il suo `fp-candidate`. Chi applica il triage può
segnare anche il `fp-candidate` come preso in carico, o filtrarlo a valle.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Backport di OpenSSH visti dal banner

```json
{"min_likelihood": 0.7, "assets": [{"asset": "10.0.1.*", "distro": "ubuntu:22.04"}]}
```

```
nmap-scan ─result──▶ cve-lookup ─findings─▶ fp-likelihood ─assessments─▶ markdown-report
    └──services─────────────────────────────▶ fp-likelihood.services
```

cve-lookup riporta le CVE della versione upstream; fp-likelihood legge la
revisione dal banner di nmap (`9.2p1 Debian 2+deb12u3` dà Debian 12 da sola,
per Ubuntu la release viene da `assets`) e chiede alla distribuzione.
Le proposte da banner hanno probabilità 0,75: con `min_likelihood` 0,7
diventano `fp-candidate` da verificare.

### Inventario SSH per le CVE di nmap

```json
{"require_packages": true, "sources": ["debian", "redhat"]}
```

```
nmap-scan ─result─▶ cve-lookup ─findings─▶ fp-likelihood ─findings─▶ finding-events
ssh-host-inventory ─packages──────────────▶ fp-likelihood.packages
```

Le CVE che cve-lookup trova sui servizi visti da nmap si confrontano con la
versione installata davvero, letta da ssh-host-inventory (con `osv_names:
source`, il default): le proposte hanno probabilità alta. `require_packages`
evita che, in un run in cui l'inventario non arriva, i `fp-candidate` si
risolvano e ricompaiano al run dopo. finding-events a valle segnala solo le
proposte nuove. Lo stesso inventario collegato a [osv-lookup](osv-lookup.md)
dà già finding con i dati della distribuzione: lì fp-likelihood serve a
poco.

### Scanner importati e host RHEL

```json
{"assets": [{"asset": "*.prod.example.com", "distro": "rhel:9"}], "products": {"php:php": "php"}, "kinds": ["scanner-vuln", "cve"]}
```

```
scanner-import ─findings─▶ fp-likelihood ─proposals─▶ jira-ticket
```

I plugin di Nessus hanno le CVE in `evidence.cves`: il finding è proposto
solo se tutte le CVE risultano corrette o non affette per RHEL 9. Senza
inventario la versione installata non c'è, e solo i `not-affected` possono
uscire. Il prodotto PHP, che la tabella interna non conosce, si collega con
`products`. Le proposte diventano un ticket di verifica per chi gestisce i
server.

## Limiti

- **Solo Debian, Ubuntu e la famiglia RHEL.** SUSE, Alpine e Windows danno
  `unknown`; i pacchetti delle applicazioni (npm, PyPI) non hanno backport e
  non si valutano.
- **Ubuntu non dice "non affetto".** Il record OSV elenca solo le release
  affette: una release assente non dice nulla, e l'esito è `unknown`.
- **Il banner non basta quasi mai.** Solo OpenSSH di Debian e Ubuntu scrive
  la revisione del pacchetto; senza inventario per gli altri servizi serve la
  versione nelle evidenze. Un banner può essere modificato, e il processo in
  esecuzione può essere precedente all'aggiornamento: per questo la
  probabilità resta sotto la soglia di default.
- **Il nome del pacchetto dal prodotto è una tabella.** PHP, PostgreSQL,
  MySQL e Tomcat hanno la versione nel nome del pacchetto sorgente e vanno
  indicati con `products`.
- **Rocky e AlmaLinux** usano i dati di Red Hat: di solito coincidono, ma un
  rebuild può arrivare giorni dopo.
- Il primo run scarica l'intero bundle di Debian (decine di MiB); i successivi
  usano la cache finché non compare una CVE nuova.

## Sicurezza

- Non contatta gli asset. Alle fonti arriva solo l'identificativo della CVE
  (nel percorso, o nessuno per il bundle di Debian): mai host, pacchetti o
  versioni dell'inventario.
- Tutte le richieste passano da `netguard`; i redirect verso un altro host
  sono rifiutati. Le URL delle fonti non sono configurabili dal nodo.
- Tetti a ogni download (bundle, record, VEX), ai pacchetti per CVE, alle
  versioni per stato e allo stato del nodo; i campi delle fonti sono troncati.
- Nessun segreto: le fonti sono pubbliche e senza chiave.
- Nessuna soppressione: il plugin non ha un'uscita che filtri i finding, non
  produce regole per finding-filter e non cambia il triage.

## Plugin collegati

- [cve-lookup](cve-lookup.md), [osv-lookup](osv-lookup.md),
  [scanner-import](scanner-import.md), [container-scan](container-scan.md):
  le sorgenti delle CVE.
- [ssh-host-inventory](ssh-host-inventory.md),
  [package-inventory](package-inventory.md): l'inventario dei pacchetti.
- [nmap-scan](nmap-scan.md), [banner-grab](banner-grab.md): i banner.
- [csaf-advisory](csaf-advisory.md): gli advisory dei vendor, con le regole VEX
  per finding-filter quando l'identità del prodotto è certa.
- [finding-events](finding-events.md), [jira-ticket](jira-ticket.md),
  [markdown-report](markdown-report.md): far arrivare le proposte a chi le
  verifica.
- [remediation-advisor](remediation-advisor.md): i passi per verificare un
  `fp-candidate`.
