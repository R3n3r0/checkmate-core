# netblock-recon

Categoria `inventory`, binario `netblock-recon` (`plugins/netblockrecon`),
runtime subprocess. Non richiede comandi di sistema né chiavi API: RIPEstat e
RDAP sono in https, le query PTR e l'handshake TLS sono implementati nel
plugin. Basta un rootfs base con i certificati CA.

Discovery che parte dallo **spazio IP** invece che dai nomi: dato l'ASN
dell'organizzazione, le sue reti note o singoli IP, ricava i prefissi, chi li
ha registrati, se sono in un cloud e, sui blocchi piccoli, quali indirizzi
sono in uso e con quali nomi. È il complemento di
[subdomain-enum](subdomain-enum.md), che parte dai domini: un server senza un
nome pubblico in un certificato sfugge a subdomain-enum, ma non a un PTR del
blocco.

**Un ASN sbagliato porta su IP di terzi.** Le uscite vanno sempre a
[surface-scope](surface-scope.md) prima di qualunque scansione: i nomi dei PTR
e dei certificati possono essere del provider (`ec2-…amazonaws.com`) o di un
cliente dell'hosting.

## Cosa fa

1. **Semi.** Da `seeds` (o dalla porta `seeds`):
   - `AS64500`: i prefissi annunciati dall'AS (RIPEstat
     `announced-prefixes`) e l'intestatario (`as-overview`, in cache 24 ore);
   - `203.0.113.0/24`: la rete così com'è, con gli ASN che la annunciano
     (`network-info`) come etichetta;
   - `203.0.113.7` o `2001:db8::7`: un solo indirizzo;
   - `org:Example S.p.A.`: **solo suggerimenti**. RIPEstat (`searchcomplete`)
     propone gli ASN il cui nome somiglia al testo: escono in
     `result.suggestions` e non vengono mai espansi. Il nome di
     un'organizzazione non dice quali reti sono davvero sue: una persona
     verifica e aggiunge l'ASN giusto ai semi.

   Le richieste a RIPEstat portano `sourceapp=checkmate`, sono sequenziali e
   al massimo 4 al secondo, condivise fra le esecuzioni (RIPEstat chiede di
   non superare 8 richieste contemporanee). Le reti private e di
   documentazione non si mandano a RIPEstat né al RIR.
2. **Blocchi RDAP.** Per ogni prefisso pubblico, con `rdap` (default), si
   chiede al RIR competente (bootstrap `ipv4.json`/`ipv6.json` di IANA, in
   memoria 24 ore) il blocco registrato: handle, nome, paese,
   organizzazione registrante (`fn` del jCard), intervallo. Al massimo
   `max_rdap` richieste per run, una ogni 250 ms.
3. **Cloud.** Prefissi e IP sono etichettati con il provider, il servizio e
   la regione dagli elenchi di
   [plugins/cloudranges](../PLUGINS.md#librerie-condivise) (AWS, GCP, Azure,
   Cloudflare, Fastly, Oracle; `cloud_providers` per restringere,
   `cloud_ranges_offline` per lo snapshot incorporato).
4. **Indirizzi dei blocchi piccoli.** I prefissi IPv4 da `/ptr_max_prefix`
   in giù (default `/22`, cioè al massimo 1024 indirizzi) e quelli IPv6 da
   `/120` si enumerano, senza doppioni fra prefissi sovrapposti. I prefissi
   più grandi compaiono in `prefixes` con `enumerated: false`. Per ogni
   indirizzo:
   - con `ptr` (default), il PTR, al resolver di `resolver` o a quello di
     sistema (al massimo 4 nomi);
   - con `tls_sans` (spento per default), **un solo handshake TLS** sulla
     porta `tls_port` (443), senza SNI e senza verifica, per leggere i SAN
     del certificato di default; nessun dato applicativo viene inviato.

   Un indirizzo è **in uso** se ha un PTR o ha completato l'handshake.

Le richieste a RIPEstat e ai RIR, le query al resolver indicato in
`resolver` e gli handshake TLS passano da netguard. Il resolver di sistema
(da `/etc/resolv.conf`) lo sceglie l'operatore e non passa da netguard, come
in [dns-audit](dns-audit.md).

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `seeds` | lista di testi | — | ASN, CIDR, IP o `org:<nome>` (al massimo 50). Vuoto = dalla porta `seeds` |
| `seed_path` | testo | — | Campo da cui leggerli se in ingresso arriva un oggetto |
| `ptr` | booleano | true | Reverse DNS degli indirizzi enumerati |
| `ptr_max_prefix` | intero | 22 | Prefisso IPv4 più grande da enumerare (16–32) |
| `tls_sans` | booleano | false | Un handshake TLS per indirizzo enumerato |
| `tls_port` | intero | 443 | Porta dell'handshake, solo con `tls_sans` |
| `include_ipv6` | booleano | true | Tiene i prefissi IPv6 annunciati |
| `rdap` | booleano | true | Blocco registrato presso il RIR |
| `cloud_providers` | lista di testi | tutti | Fra `aws`, `gcp`, `azure`, `cloudflare`, `fastly`, `oracle` |
| `cloud_ranges_offline` | booleano | false | Solo lo snapshot incorporato degli elenchi cloud |
| `resolver` | testo | di sistema | IP del resolver per i PTR, porta facoltativa (`9.9.9.9:53`) |
| `iterate` | booleano | false | Un IP in uso per giro sulla porta `hosts` |
| `max_prefixes` | intero | 200 | Prefissi per run (1–2000) |
| `max_ips` | intero | 4096 | Indirizzi enumerati per run (1–16384) |
| `max_tls` | intero | 256 | Handshake per run (1–2048) |
| `max_rdap` | intero | 50 | Richieste RDAP per run (1–200) |
| `concurrency` | intero | 20 | Query e handshake in parallelo (1–100) |
| `query_timeout_ms` | intero | 3000 | Per PTR e per handshake, massimo 10000 |
| `timeout_ms` | intero | 300000 | Intera esecuzione, massimo 600000 |

Campi sconosciuti, semi non riconosciuti (un dominio non è un seme), ASN
fuori da 1–4294967295, reti più grandi di `/8` (IPv4) o `/16` (IPv6),
`org:` con meno di 3 caratteri, `tls_port` senza `tls_sans`, `resolver`
senza `ptr`, resolver che netguard non ammette (metadata cloud, link-local),
provider sconosciuti e valori fuori scala sono rifiutati con un errore.

`iterate` è spento per default perché i nomi e gli IP vanno prima filtrati
da surface-scope, che legge le liste intere.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `seeds` | `any` | Un seme, una lista, un testo con semi separati da virgole o a capo, un oggetto (vedi `seed_path`). Usato solo se `seeds` in config è vuoto; i valori non validi sono ignorati con un avviso |
| uscita `hosts` | `host` | Gli IP in uso: uno per giro con `iterate`, altrimenti la lista |
| uscita `ips` | `any` | Lista ordinata degli IP in uso |
| uscita `names` | `any` | Nomi dai PTR e dai SAN, senza wildcard, ordinati (al massimo 5000) |
| uscita `prefixes` | `any` | Per prefisso: `seed`, `prefix`, `source` (`seed` o `announced`), `asn`, `holder`, `rdap_name`, `rdap_handle`, `rdap_range`, `rdap_server`, `country`, `org`, `cloud`, `cloud_detail`, `enumerated`, `in_use` |
| uscita `result` | `any` | `seeds` (per seme `type`, `holder`, `prefixes`, `suggestions`, `error`), `suggestions` (`query`, `asn`, `description`), conteggi (`prefixes`, `enumerated_ips`, `ips_in_use`, `names`, `ptr_queries`, `tls_handshakes`, `ripestat_requests`, `rdap_requests`), `cloud_sources`, `warnings`, `errors`, `error` |
| uscita `findings` | `findings` | Finding `netblock-asset` |

**Quando l'uscita `findings` non c'è.** Se RIPEstat non risponde per un
ASN, se i prefissi superano `max_prefixes`, gli indirizzi `max_ips` o gli
handshake `max_tls`, se un PTR non si conclude (resolver che non risponde) o
se il tempo scade, l'uscita `findings` non viene emessa: i finding del run
precedente restano aperti, e `result` dice perché. Non c'è nemmeno se `ptr`
e `tls_sans` sono entrambi spenti (nessun indirizzo sondato). Un `SERVFAIL`
o `REFUSED` sul PTR, frequente sulle zone inverse delegate male, vale
"nessun PTR" e non rende il controllo incompleto; RDAP, intestatario ed
elenchi cloud sono etichette, e un loro errore è solo un avviso.

La UI è una tabella dei prefissi con le colonne `seed`, `prefix`, `asn`,
`holder`, `rdap_name`, `country`, `cloud`, `enumerated`, `in_use`.

## Finding

Kind `netblock-asset`. Asset: il seme in forma canonica (`AS64500`,
`203.0.113.0/24`, `203.0.113.7`), cioè ciò che l'utente ha indicato come
bersaglio. Un IP che sta in due semi ha un finding per seme.

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `netblock-asset` | `ip/<indirizzo>` | `info` | Un IP del seme in uso: ha un PTR o risponde in TLS. Evidence: `ip`, `prefix`, `ptr`, `ptr_status`, `tls_port`, `tls_names`, `tls_issuer`, `cloud` |

Non è un problema di per sé: serve al **delta**. Con
[finding-events](finding-events.md) su `new` e `resolved`, un IP che compare
(nuovo PTR, nuovo servizio TLS) o sparisce diventa un evento.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Dall'ASN allo scope

```json
{"seeds": ["AS64500"], "ptr_max_prefix": 22}
```

I prefissi annunciati dall'AS diventano reti, i PTR dei blocchi fino a /22
diventano nomi. [surface-scope](surface-scope.md) tiene solo i nomi e gli IP
nello scope (i PTR del provider restano fuori) prima di
[port-scan](port-scan.md), [nmap-scan](nmap-scan.md) e
[cve-lookup](cve-lookup.md).

```
netblock-recon ──names──▶ surface-scope ──host──▶ port-scan ──▶ nmap-scan ──▶ cve-lookup
```

### Delta degli IP in uso

```json
{"seeds": ["203.0.113.0/24", "198.51.100.0/24"], "tls_sans": true, "resolver": "9.9.9.9"}
```

Ogni settimana si rileggono i blocchi propri, con i SAN TLS (qui il traffico
verso gli IP è voluto: sono reti certe). Un IP che compare o sparisce
diventa un evento `new` o `resolved` di [finding-events](finding-events.md),
che [markdown-report](markdown-report.md) raccoglie in un rapporto "delta
IP".

```
netblock-recon ──findings──▶ finding-events (new, resolved) ──▶ markdown-report
```

### Trovare l'ASN dell'organizzazione

```json
{"seeds": ["org:Example S.p.A.", "203.0.113.0/24"], "ptr": false, "include_ipv6": false}
```

Con `org:` RIPEstat propone gli ASN con un nome simile: escono in
`result.suggestions` e non vengono espansi. Una persona verifica quale è
davvero dell'organizzazione (blocchi RDAP, contatti) e lo aggiunge ai semi;
intanto il CIDR noto si legge come sempre. Senza sonde non nasce alcun
finding: è un inventario.

```
netblock-recon ──result──▶ markdown-report
```

## Limiti

- I prefissi annunciati sono quelli visti dai collettori RIS di RIPE: un
  prefisso annunciato solo localmente, o non annunciato affatto, non compare.
  Le reti note vanno date anche come CIDR.
- I prefissi grandi non si enumerano: un /16 annunciato compare in
  `prefixes`, ma i suoi indirizzi no. Per quelli serve
  [port-scan](port-scan.md) dopo surface-scope, o un `ptr_max_prefix` più
  basso con un `max_ips` adeguato.
- IPv6 si enumera solo da /120: lo spazio è troppo grande per i PTR a
  tappeto.
- Un IP senza PTR e senza TLS sulla porta scelta non risulta in uso, anche
  se ha altri servizi.
- Il certificato letto è quello di default dell'indirizzo, senza SNI: un
  server che ospita molti siti ne mostra uno solo.
- RDAP: si chiede il blocco del prefisso; i RIR limitano le richieste, e
  `max_rdap` tiene basso il numero per run.
- La ricerca per organizzazione dipende dai nomi registrati: sigle e nomi
  commerciali diversi dalla ragione sociale sfuggono.

## Sicurezza

- Nessuna scansione di porte: al massimo un PTR e un handshake TLS (opt-in)
  per indirizzo, nei tetti di `max_ips` e `max_tls`. L'handshake non invia
  dati applicativi e si chiude subito.
- Gli IP enumerati vengono solo dai semi: un `org:` non si espande mai, e un
  ASN si legge solo se è scritto nei semi.
- Le reti private e di documentazione non vengono mandate a RIPEstat né ai
  RIR, che non ne saprebbero nulla e imparerebbero la rete interna.
- Le URL delle fonti si sostituiscono solo con
  `NETBLOCK_RECON_RIPESTAT_URL` e `NETBLOCK_RECON_RDAP_BOOTSTRAP_URL`, che
  esistono per i test: non sono nella config del nodo.
- Le risposte sono trattate come ostili: 4 MiB per RIPEstat, 1 MiB per RDAP
  e bootstrap, 5000 prefissi per ASN, 4 PTR per indirizzo, 50 nomi per
  certificato, testi troncati e senza caratteri di controllo.

## Plugin collegati

- [surface-scope](surface-scope.md): dove vanno sempre nomi e IP.
- [asn-lookup](asn-lookup.md): il percorso inverso, da un IP al suo ASN.
- [subdomain-enum](subdomain-enum.md), [ct-monitor](ct-monitor.md): la
  discovery dai nomi.
- [dangling-dns](dangling-dns.md), [cloud-inventory](cloud-inventory.md): gli
  IP cloud.
- [port-scan](port-scan.md), [finding-events](finding-events.md),
  [markdown-report](markdown-report.md).
