# threat-intel

Categoria `scan`, binario `threat-intel` (`plugins/threatintel`), runtime
subprocess. Non richiede comandi di sistema: basta un rootfs base con i
certificati CA. Serve un Auth-Key di abuse.ch (gratuito) o la chiave di
un'altra fonte (OTX, AbuseIPDB, VirusTotal Premium), vedi [Chiavi](#chiavi).

## Cosa fa

Cerca IP pubblici e domini nelle fonti di threat intelligence:

| Fonte | Richiesta | Cosa cerca |
|---|---|---|
| `urlhaus` | `POST https://urlhaus-api.abuse.ch/v1/host/` (`host=<asset>`) | URL di distribuzione di malware osservate sull'host |
| `threatfox` | `POST https://threatfox-api.abuse.ch/api/v1/` (`{"query":"search_ioc","search_term":<asset>}`) | IOC: C&C di botnet, payload delivery e altri |
| `otx` (facoltativa) | `GET https://otx.alienvault.com/api/v1/indicators/<IPv4\|IPv6\|domain>/<asset>/general` | Pulse di AlienVault OTX che citano l'indicatore |
| `abuseipdb` (facoltativa) | `GET https://api.abuseipdb.com/api/v2/check?ipAddress=<ip>&maxAgeInDays=<n>` | Reputazione dell'IP dalle segnalazioni di abuso (scansioni, brute force, spam). **Solo IP** |
| `virustotal` (facoltativa, **solo Premium**) | `GET https://www.virustotal.com/api/v3/ip_addresses/<ip>` o `/domains/<dominio>` | Verdetti dei motori nell'ultima analisi (`last_analysis_stats`) |

AbuseIPDB e VirusTotal sono il "reputation-intel" della roadmap: invece di un
plugin separato, che si sovrapporrebbe a threat-intel e a
[dnsbl-check](dnsbl-check.md), sono due fonti in più dello stesso nodo, con
gli stessi ingressi, le stesse uscite e le stesse regole sui finding. Talos
non ha un'API pubblica e non è supportato.

AbuseIPDB si interroga senza `verbose`: l'elenco delle singole segnalazioni
porta i commenti liberi di chi segnala, che possono contenere dati personali
e non servono al finding. I domini non gli vengono mandati: la loro riga ha
`status` `not-applicable`, che non rende il controllo incompleto.

## Chiavi

**URLhaus e ThreatFox richiedono un Auth-Key di abuse.ch**, nell'header
`Auth-Key`. Lo si ottiene gratis su <https://auth.abuse.ch/>. Senza chiave le
API rispondono 401. OTX vuole la sua chiave nell'header `X-OTX-API-KEY`,
AbuseIPDB nell'header `Key` (il piano gratuito ammette 1000 controlli al
giorno), VirusTotal nell'header `x-apikey`.

**VirusTotal solo con una chiave Premium.** I termini della Public API
(gratuita) vietano l'uso in prodotti o servizi commerciali e in flussi di
lavoro aziendali, che è proprio quello di uno scanner continuo. Il plugin non
può capire da solo che tipo di chiave sia: con la fonte `virustotal`
l'operatore deve impostare `virustotal_premium: true`, dichiarando che la
chiave è di un contratto Premium. Senza la dichiarazione il nodo fallisce
prima di qualunque richiesta, anche se la fonte arriva dal default perché
`virustotal_key_env` è indicata.

Le chiavi si indicano per **nome** di variabile d'ambiente:

1. impostare le variabili sull'host, es. `THREAT_INTEL_ABUSECH_KEY=…`,
   `THREAT_INTEL_OTX_KEY=…`;
2. autorizzarle: `PLUGIN_ENV_ALLOW=THREAT_INTEL_*` (o i nomi esatti);
3. nel nodo, `auth_key_env: THREAT_INTEL_ABUSECH_KEY` e, se servono,
   `otx_key_env: THREAT_INTEL_OTX_KEY`, `abuseipdb_key_env:
   THREAT_INTEL_ABUSEIPDB_KEY`, `virustotal_key_env:
   THREAT_INTEL_VIRUSTOTAL_KEY` (con `virustotal_premium: true`).

Se una fonte selezionata non ha la sua chiave, o la variabile è vuota, il
nodo fallisce. Una chiave rifiutata (401/403) rende il controllo incompleto.
Nessuna chiave compare negli errori, e i redirect verso un host diverso sono
rifiutati, perché gli header li seguirebbero.

## Ingresso

| Porta | Tipo | Contenuto |
|---|---|---|
| `assets` | `any` | IP o domini, nelle forme di [dnsbl-check](dnsbl-check.md#ingresso) |
| `findings` | `findings` | Finding da cui prendere gli asset. Passano a valle invariati |

Gli IP non pubblici non vengono mai mandati alle fonti. I nomi non vengono
risolti: si cercano come domini.

## Configurazione

| Campo | Tipo | Default | Note |
|---|---|---|---|
| `sources` | lista di `urlhaus`, `threatfox`, `otx`, `abuseipdb`, `virustotal` | `urlhaus`, `threatfox`, più `otx`, `abuseipdb` e `virustotal` se è indicata la loro chiave | Almeno una |
| `auth_key_env` | stringa | — | Nome della variabile con l'Auth-Key di abuse.ch. Obbligatoria con `urlhaus` o `threatfox` |
| `otx_key_env` | stringa | — | Nome della variabile con la chiave OTX. Obbligatoria con `otx` |
| `abuseipdb_key_env` | stringa | — | Nome della variabile con la chiave AbuseIPDB. Obbligatoria con `abuseipdb` |
| `abuseipdb_max_age_days` | intero | 90 | 1–365: finestra delle segnalazioni (`maxAgeInDays`). Solo con `abuseipdb` |
| `abuseipdb_min_score` | intero | 25 | 0–100: `abuseConfidenceScore` da cui l'IP diventa un finding. Solo con `abuseipdb` |
| `virustotal_key_env` | stringa | — | Nome della variabile con la chiave VirusTotal Premium. Obbligatoria con `virustotal` |
| `virustotal_premium` | booleano | false | Obbligatorio a `true` con `virustotal`: dichiara che la chiave è Premium |
| `virustotal_min_detections` | intero | 2 | 1–20: motori con verdetto `malicious` da cui l'asset diventa un finding. Solo con `virustotal` |
| `max_assets` | intero | 25 | 1–200. Oltre, errore |
| `timeout_ms` | intero | 120000 | Massimo 120000 |

## Uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| `findings` | `findings` | I finding in ingresso più i finding `threat-intel`. Assente se una fonte non ha risposto per anche un solo asset |
| `matched` | `findings` | Solo i finding `threat-intel`, emessa solo se ce n'è almeno uno |
| `unchecked` | `findings` | I finding in ingresso invariati, solo quando `findings` manca |
| `result` | `any` | Una riga per asset e fonte: `asset`, `source`, `status` (`listed`, `clean`, `error`, `not-checked`, `not-applicable` per un dominio su AbuseIPDB), `severity`, `summary` |
| `summary` | `any` | `assets`, `invalid`, `skipped`, `sources`, `requests`, `listed`, `source_ok`, `warnings` |

## Finding

- `kind`: `threat-intel`
- `key`: `<fonte>/<tipo di indicatore>`: `urlhaus/ip`, `urlhaus/domain`,
  `threatfox/ip`, `threatfox/domain`, `otx/ip`, `otx/domain`,
  `abuseipdb/ip`, `virustotal/ip`, `virustotal/domain`
- `asset`: l'IP o il dominio in forma canonica

| Fonte | Gravità | Evidence |
|---|---|---|
| `urlhaus` | **high** se almeno una URL è `online`, altrimenti medium | `urls`, `online`, `threats`, `tags`, `sample_urls` (5), `last_added`, `blacklists` |
| `threatfox` | **high** se un IOC è `botnet_cc` o `payload_delivery` con confidenza ≥ 50, altrimenti medium | `iocs`, `threat_types`, `malware`, `tags`, `max_confidence`, `first_seen`, `last_seen`, `sample_iocs` (5) |
| `otx` | medium | `pulses`, `sample_pulses` (5), `malware_families` |
| `abuseipdb` | **high** con punteggio ≥ 75, altrimenti medium. Nessun finding sotto `abuseipdb_min_score`, senza segnalazioni nella finestra o con l'IP in whitelist di AbuseIPDB | `abuse_confidence_score`, `total_reports`, `distinct_reporters`, `max_age_days`, `last_reported_at`, `is_tor`, `country`, `usage_type`, `isp`, `network_domain` |
| `virustotal` | **high** con almeno 5 motori `malicious`, altrimenti medium. Nessun finding sotto `virustotal_min_detections` o per un asset mai visto (404) | `malicious`, `suspicious`, `harmless`, `undetected`, `reputation`, `sample_engines` (5), `verdicts`, `last_analysis_date` |

I titoli non contengono conteggi né nomi di malware, che cambiano da un run
all'altro: `<asset> distribuisce malware secondo URLhaus`, `<asset> compare
tra gli IOC di ThreatFox`, `<asset> compare negli indicatori di AlienVault
OTX`, `<asset> ha segnalazioni di abuso su AbuseIPDB`, `<asset> e' segnalato
come malevolo su VirusTotal`.

La ricerca di ThreatFox è larga (`exact_match: false`), perché un IP compare
negli IOC di tipo `ip:port`. I risultati si filtrano qui: valgono solo gli
IOC il cui host è proprio l'asset (`198.51.100.9:443` per `198.51.100.9`, non
`198.51.100.99:443`).

I finding in ingresso passano invariati. Le regole del passaggio sono in
[kev-check: Passaggio dei finding e proprietà](kev-check.md#passaggio-dei-finding-e-proprietà).

## Limiti di richiesta

Al massimo 2 richieste al secondo verso abuse.ch (URLhaus e ThreatFox
insieme), 2 verso OTX, 2 verso AbuseIPDB e 2 verso VirusTotal, condivise fra
le esecuzioni. Un 429 (quota giornaliera di AbuseIPDB esaurita, quota del
contratto VirusTotal) rende il controllo incompleto. Con le due fonti di
abuse.ch, 25 asset costano circa 25 secondi. Risposte di al massimo 4 MiB.

Le variabili `THREAT_INTEL_URLHAUS_URL`, `THREAT_INTEL_THREATFOX_URL`,
`THREAT_INTEL_OTX_URL`, `THREAT_INTEL_ABUSEIPDB_URL` e
`THREAT_INTEL_VIRUSTOTAL_URL` sostituiscono le URL delle fonti. Esistono per i test
e non sono nella config del nodo: lì chi modifica il workflow potrebbe
mandare le chiavi a un proprio server.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo. Le variabili citate vanno
impostate sull'host ed elencate in `PLUGIN_ENV_ALLOW`.

### Host della scansione su URLhaus e ThreatFox

```json
{"auth_key_env": "THREAT_INTEL_ABUSECH_KEY"}
```

Gli asset arrivano dai finding di [nmap-scan](nmap-scan.md) sulla porta
`findings` e vengono cercati sulle due fonti di abuse.ch. Un asset proprio
che compare come C&C o distributore di malware è quasi sempre compromesso:
il finding è `high` ed esce anche su `matched`, che emette solo se c'è
qualcosa, quindi `notify` gira solo quando serve.

```
nmap-scan ──findings──▶ threat-intel ──matched──▶ notify (porta findings)
```

### Sottodomini anche su AlienVault OTX

```json
{"auth_key_env": "THREAT_INTEL_ABUSECH_KEY", "otx_key_env": "THREAT_INTEL_OTX_KEY"}
```

[subdomain-enum](subdomain-enum.md) manda un sottodominio alla volta.
Senza `sources`, con `otx_key_env` indicata, le fonti sono tutte e tre. La
tabella ha una riga per nome e fonte, con `status` `listed` o `clean` e una
sintesi (numero di URL di malware, IOC o pulse).

```
subdomain-enum ──subdomain──▶ threat-intel (assets) ──matched──▶ notify (porta findings)
```

### Elenco di IP pubblici solo su OTX

```json
{"sources": ["otx"], "otx_key_env": "THREAT_INTEL_OTX_KEY", "max_assets": 100}
```

Senza una chiave abuse.ch: un nodo [csv](../PLUGINS.md) in modo `table`, con
una colonna `ip` (`198.51.100.7`, `203.0.113.20`), passa l'intero elenco
sulla porta `assets`, e si interroga solo OTX. I finding `threat-intel`
finiscono nel report di [markdown-report](markdown-report.md).

```
csv (mode: table, colonna ip) ──out──▶ threat-intel (assets) ──findings──▶ markdown-report
```

### Reputazione AbuseIPDB degli IP esposti

```json
{"auth_key_env": "THREAT_INTEL_ABUSECH_KEY", "abuseipdb_key_env": "THREAT_INTEL_ABUSEIPDB_KEY", "abuseipdb_max_age_days": 30, "abuseipdb_min_score": 50}
```

Gli IP pubblici dei finding di [nmap-scan](nmap-scan.md) si cercano su
URLhaus, ThreatFox e AbuseIPDB, con le segnalazioni degli ultimi 30 giorni.
Un IP proprio con punteggio di abuso almeno 50 sta scansionando o
attaccando altri sistemi (un host compromesso, un proxy aperto, un NAT con
un client infetto): il finding `abuseipdb/ip` è medium, high da 75, e
[risk-score](risk-score.md) lo porta in cima.

```
nmap-scan ──findings──▶ threat-intel ──findings──▶ risk-score ──findings──▶ notify
```

Con un contratto VirusTotal Premium si aggiungono `"virustotal_key_env":
"THREAT_INTEL_VIRUSTOTAL_KEY"` e `"virustotal_premium": true`.

## Limiti

- Le fonti di abuse.ch e OTX sono contributi della comunità: falsi positivi
  possibili, soprattutto per IP condivisi (hosting, CDN) e per OTX.
- Un dominio si cerca com'è: un IOC sul dominio padre non vale per un
  sottodominio, e viceversa.
- AbuseIPDB misura le segnalazioni di abuso, non la compromissione: un IP di
  uscita condiviso (NAT, VPN, proxy) prende il punteggio di tutti i client.
  I resolver e i crawler noti sono in whitelist e non producono finding.
- I verdetti di VirusTotal sono quelli dell'ultima analisi già fatta: il
  plugin non chiede una nuova scansione, che manderebbe l'asset a decine di
  motori di terze parti.
- Forma delle risposte e codici di stato sono quelli della documentazione
  pubblica di URLhaus, ThreatFox e OTX a novembre 2026: i test usano server
  finti.

## Sicurezza

- Al bersaglio non arriva traffico: l'asset viene solo mandato alle fonti,
  e mai un IP non pubblico. A AbuseIPDB arrivano solo IP.
- Nessuna fonte riceve segnalazioni: il plugin legge e basta (niente
  `report` di AbuseIPDB, niente rescan né commenti su VirusTotal).
- Le chiavi si indicano per nome di variabile d'ambiente, mai per valore, e
  non compaiono negli errori. I redirect verso un host diverso sono
  rifiutati, perché porterebbero con sé gli header con la chiave.
- Le richieste passano da `netguard`: metadata cloud e link-local sono
  sempre bloccati, le reti private con `NETGUARD_BLOCK_PRIVATE=1`.
- Le URL delle fonti non sono configurabili dal nodo (vedi
  [Limiti di richiesta](#limiti-di-richiesta)).

## Plugin collegati

- [dnsbl-check](dnsbl-check.md), [asn-lookup](asn-lookup.md),
  [shodan-host](shodan-host.md): reputazione, rete ed esposizione degli
  stessi asset, con gli stessi ingressi.
- [subdomain-enum](subdomain-enum.md): per scoprire i nomi da controllare.
- [risk-score](risk-score.md), [markdown-report](markdown-report.md): per
  ordinare i finding e farne un report.
