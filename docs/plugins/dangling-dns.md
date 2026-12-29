# dangling-dns

Categoria `scan`, binario `dangling-dns` (`plugins/danglingdns`), runtime
subprocess. Non richiede comandi di sistema: query DNS, RDAP e sonde TCP sono
implementate nel plugin. Basta un rootfs base.

Cerca i record DNS rimasti a puntare verso risorse che non ci sono più e che
qualcun altro può prendere: un nameserver il cui dominio è tornato libero, una
zona cancellata presso il provider DNS con la delega ancora al suo posto, un
server di posta in un dominio scaduto, un IP cloud rilasciato. I CNAME orfani
sono di [subdomain-takeover](subdomain-takeover.md).

Il plugin **produce solo evidenze**: non registra domini, non crea zone, non
rivendica IP.

## Cosa fa

Per ogni nome esegue i controlli di `checks` (default `ns` e `mx`).

### `ns`: deleghe

Se il nome è l'apice di una zona delegata (il resolver risponde con record NS
propri), si guardano i suoi nameserver. Se il resolver risponde `SERVFAIL` o
`REFUSED`, che è proprio ciò che succede quando una delega è rotta, gli NS si
leggono dal **referral** della zona madre: si cerca il primo antenato con NS
propri e si chiede ai suoi nameserver, senza ricorsione, la delega del nome.

Per ogni nameserver:

1. **Registrazione del suo dominio** (quello registrabile, per esempio
   `dead-dns.net` per `ns1.dead-dns.net`). Prima il DNS: se il resolver
   conosce il dominio (NS in risposta, o `SERVFAIL` di una delega rotta) è
   registrato e RDAP non serve. Solo un `NXDOMAIN` fa partire una richiesta
   RDAP al registro del TLD (bootstrap di IANA, in memoria 24 ore): `404` vuol
   dire **non registrato**; una risposta con stato `redemption period`,
   `pending delete`, `client hold`, `server hold`, `pending restore` o con la
   data di scadenza passata vuol dire **scaduto**. Se il registro del TLD non
   offre RDAP vale il `NXDOMAIN` del DNS (`confirmed_by: dns`).
2. **Autorità**, se il dominio è registrato: si risolve il nameserver e gli si
   chiede il SOA della zona senza ricorsione (al massimo due indirizzi). Una
   risposta `NOERROR` con il flag AA è `ok`; `REFUSED`, `SERVFAIL` o una
   risposta senza autorità è `lame`; un nameserver senza indirizzi è
   `unresolvable`; nessuna risposta è `unreachable` (nessun finding: può
   essere un problema di rete del momento).

Se **tutti** i nameserver della delega sono `lame` o `unresolvable` la delega
è **orfana**: succede quando la zona è stata cancellata presso il provider DNS
(Route 53, Azure DNS, Cloud DNS) e la delega è rimasta, e chi ricrea la zona
sugli stessi server ne prende il controllo.

### `mx`: posta

Si leggono i record MX del nome (il null MX `.` di RFC 7505 è ignorato, al
massimo 10). Per ogni server di posta si verifica la registrazione del suo
dominio come per gli NS; se il dominio è registrato si controlla che il nome
esista. Un `SERVFAIL` del resolver per gli MX vuol dire che la zona non
risolve: nessun record è servito a nessuno, e l'eventuale delega rotta la
riporta il controllo `ns`.

### `a`: IP cloud abbandonati

Gira **solo se è arrivato `cloud_assets`**, l'inventario degli IP che
l'organizzazione possiede davvero: senza, non si sa cosa è "fuori
inventario". Per ogni A/AAAA diretto del nome (un CNAME si salta):

- un IP nelle reti di `netblocks` o fra gli IP di `cloud_assets` è `known`;
- un IP fuori dagli elenchi di [plugins/cloudranges](../PLUGINS.md#librerie-condivise)
  per i provider di `cloud_providers` è `not-cloud` (default AWS, GCP, Azure e
  Oracle: le CDN hanno IP condivisi, e un record verso di esse non si
  "prende");
- un IP cloud fuori inventario riceve una connessione TCP sulle porte di
  `probe_ports` (default 80 e 443): se una connessione riesce o viene
  rifiutata l'IP è vivo (`reachable`), se vanno tutte in timeout il record è
  **dangling**.

Le query al resolver indicato in `resolver`, ai nameserver autoritativi, le
richieste RDAP e le sonde TCP passano da netguard. Il resolver di sistema
(da `/etc/resolv.conf`) lo sceglie l'operatore e non passa da netguard, come
in [dns-audit](dns-audit.md). Le cache (registrazione dei domini) valgono per
l'esecuzione: più nomi con gli stessi nameserver costano una verifica sola.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `hosts` | lista di testi | — | Nomi da controllare (al massimo 1000). Vuoto = dalla porta `hosts` |
| `host_path` | testo | — | Campo da cui leggere i nomi se in ingresso arriva un oggetto |
| `checks` | lista di testi | `ns`, `mx` | Fra `ns`, `mx`, `a`. `a` va chiesto e richiede `cloud_assets` |
| `resolver` | testo | di sistema | IP del resolver ricorsivo, porta facoltativa (`9.9.9.9:53`) |
| `cloud_providers` | lista di testi | `aws`, `gcp`, `azure`, `oracle` | Provider i cui IP si considerano riassegnabili; ammessi anche `cloudflare`, `fastly` |
| `probe_ports` | lista di interi | 80, 443 | Porte TCP provate sugli IP cloud, al massimo 4 |
| `cloud_ranges_offline` | booleano | false | Usa solo lo snapshot incorporato degli elenchi cloud, senza scaricarli |
| `concurrency` | intero | 10 | Nomi in parallelo (1–50) |
| `max_hosts` | intero | 200 | Nomi per esecuzione (1–1000) |
| `max_rdap` | intero | 50 | Domini verificabili via RDAP per esecuzione (1–200) |
| `query_timeout_ms` | intero | 3000 | Per query DNS e per sonda TCP, massimo 10000 |
| `timeout_ms` | intero | 120000 | Intera esecuzione, massimo 600000 |

Campi sconosciuti, controlli ripetuti o sconosciuti, provider sconosciuti,
porte fuori scala, resolver che non sono un IP o che netguard non ammette
(metadata cloud, link-local) e nomi non validi in config sono rifiutati con un
errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `hosts` (obbligatorio) | `any` | Un nome, una lista, l'uscita `subdomains` di subdomain-enum, finding `subdomain`, URL (se ne prende l'host). Gli IP sono ignorati |
| ingresso `cloud_assets` | `any` | Inventario cloud: le uscite `assets` o `hosts` di [cloud-inventory](cloud-inventory.md), o qualunque lista con IP |
| ingresso `netblocks` | `any` | Reti proprie, CIDR o IP |
| uscita `result` | `danglingdns` | `checked`, `checks`, `rows` (per ogni controllo `host`, `check`, `target`, `state`, `severity`, `detail`), `findings`, `cloud_assets`, `rdap_queries`, `warnings`, `errors`, `error` |
| uscita `findings` | `findings` | Finding `dangling-dns` |

Gli stati delle righe: `ok`, `unregistered`, `expired`, `lame`,
`unresolvable`, `unreachable`, `nxdomain`, `dangling`, `reachable`,
`not-cloud`, `known`, `skipped`, `error`.

**Quando l'uscita `findings` non c'è.** Se anche un solo controllo non si è
concluso (resolver che non risponde, RDAP in errore, `max_rdap` superato,
tempo scaduto), se i nomi superano `max_hosts`, o se `a` è fra i `checks` ma
`cloud_assets` non è arrivato, l'uscita `findings` non viene emessa: i finding
del run precedente restano aperti, e `result` dice perché.

La UI è una tabella con le colonne `host`, `check`, `target`, `state`,
`severity`, `detail`.

## Finding

Kind `dangling-dns`. Asset: il nome controllato (per `ns/` l'apice della zona
delegata).

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `dangling-dns` | `ns/<nameserver>` | `high` | Il dominio del nameserver non è registrato o è scaduto: chi lo registra risponde per tutta la zona. Evidence: `zone`, `nameserver`, `nameservers`, `source` (`resolver` o `referral:<zona madre>`), `registrable_domain`, `registration`, `confirmed_by`, `rdap_server`, `rdap_status`, `expires_at` |
| `dangling-dns` | `ns/<nameserver>` | `high` | Delega orfana: nessun nameserver della delega serve la zona. Evidence: come sopra, `state`, `orphaned_delegation: true` |
| `dangling-dns` | `ns/<nameserver>` | `low` | Un nameserver `lame` o `unresolvable` mentre gli altri rispondono |
| `dangling-dns` | `mx/<server>` | `medium` | Il dominio del server di posta non è registrato o è scaduto: chi lo registra riceve la posta. Evidence: `mx`, `preference`, `registrable_domain`, `registration`, `confirmed_by`, RDAP |
| `dangling-dns` | `mx/<server>` | `low` | Il server di posta non esiste (`NXDOMAIN`) in un dominio registrato |
| `dangling-dns` | `a/<ip>` | `medium` | IP di un provider cloud fuori inventario che non risponde sulle porte provate. Evidence: `ip`, `provider`, `service`, `region`, `prefix`, `ports_probed`, `reachable` |

`dns-audit` riporta già `lame/<ns>` sull'apice di una zona: dangling-dns
guarda anche i sottodomini delegati e la registrazione dei domini dei
nameserver, che dns-audit non verifica. I due si correlano sullo stesso asset.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Deleghe e posta di tutti i sottodomini

```json
{"checks": ["ns", "mx"], "concurrency": 20}
```

[subdomain-enum](subdomain-enum.md) con `iterate` spento passa l'elenco intero
sulla porta `hosts`. Per ogni nome che è l'apice di una zona si controllano i
nameserver delegati, e per ogni nome i record MX. Un `ns/` high va tolto
subito dalla delega; `notify` lo consegna.

```
subdomain-enum ──subdomains──▶ dangling-dns ──findings──▶ notify
```

### IP cloud abbandonati, con l'inventario AWS

```json
{"checks": ["a", "ns", "mx"], "cloud_providers": ["aws"], "probe_ports": [80, 443]}
```

L'uscita `assets` di [cloud-inventory](cloud-inventory.md) (con `iterate`
spento) va sulla porta `cloud_assets`: sono gli IP che l'account possiede. Un
nome che punta a un IP AWS fuori da quell'elenco e muto su 80 e 443 diventa un
finding `a/<ip>`. [finding-correlate](finding-correlate.md) riunisce i finding
con quelli degli altri rami, `notify` avvisa.

```
subdomain-enum ──subdomains──▶ dangling-dns.hosts
cloud-inventory ──assets─────▶ dangling-dns.cloud_assets ──findings──▶ finding-correlate ──▶ notify
```

### Domini noti con un resolver scelto

```json
{"hosts": ["example.com", "example.org", "dev.example.com"], "resolver": "9.9.9.9"}
```

Una lista fissa di domini aziendali, risolti con un resolver pubblico invece
di quello di sistema. Con [dns-audit](dns-audit.md) sullo stesso dominio e
[finding-correlate](finding-correlate.md) a valle (i due rami su `findings` e
`findings_b`), una delega orfana e un nameserver lame della stessa zona si
leggono insieme.

```
dangling-dns ──findings──▶ finding-correlate.findings
dns-audit ──findings─────▶ finding-correlate.findings_b
```

## Limiti

- Il controllo `a` è un'euristica: un IP cloud che filtra 80 e 443 ma è vivo
  su altre porte, o che appartiene a un account non inventariato, risulta
  dangling. Per questo è `medium` e richiede l'inventario; `probe_ports`
  permette di provare le porte del servizio.
- RDAP solo quando il DNS dice `NXDOMAIN`: un dominio registrato ma senza
  delega (in attesa, parcheggiato) risulta registrato. Alcuni registri
  limitano le richieste RDAP; `max_rdap` tiene basso il numero per
  esecuzione.
- Gli MX si guardano solo sul nome stesso, non sui sottodomini che non sono
  in ingresso.
- Il referral della zona madre si chiede ai primi tre nameserver della madre,
  al primo indirizzo di ciascuno.
- Un nameserver che non risponde (`unreachable`) non produce finding: una
  delega orfana con server che vanno in timeout invece di rifiutare non viene
  riconosciuta come tale.

## Sicurezza

- Nessuna registrazione, nessuna creazione di zone, nessuna rivendicazione di
  IP: solo query DNS di lettura, GET RDAP e connessioni TCP chiuse subito.
- Le query ai nameserver autoritativi, che di fatto sceglie chi controlla i
  domini interrogati, passano da netguard; anche quelle al resolver indicato
  in config, le richieste RDAP (con redirect limitati) e le sonde TCP.
- Le risposte sono trattate come ostili: al massimo 13 NS per zona, 10 MX,
  16 indirizzi per nome, risposte RDAP di 1 MiB e bootstrap di 4 MiB, stati
  troncati.
- Il bootstrap RDAP si sostituisce solo con la variabile
  `DANGLING_DNS_RDAP_BOOTSTRAP_URL`, che esiste per i test: non è nella config
  del nodo, dove permetterebbe di indicare un registro qualunque.

## Plugin collegati

- [subdomain-enum](subdomain-enum.md), [surface-scope](surface-scope.md): da
  dove arrivano i nomi.
- [cloud-inventory](cloud-inventory.md): l'inventario degli IP cloud per il
  controllo `a`.
- [subdomain-takeover](subdomain-takeover.md): i CNAME orfani.
- [dns-audit](dns-audit.md), [rdap-domain](rdap-domain.md): la configurazione
  dei nameserver e la scadenza dei propri domini.
- [finding-correlate](finding-correlate.md), [notify](notify.md).
