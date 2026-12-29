# rdap-domain

Categoria `scan`, binario `rdap-domain` (`plugins/rdapdomain`), runtime
subprocess. Non richiede comandi di sistema: basta un rootfs base con i
certificati CA, perché i server RDAP sono in https.

## Cosa verifica

Legge la registrazione di un dominio via RDAP (RFC 9082/9083), il successore
strutturato di WHOIS:

- registrar (nome dal jCard e IANA Registrar ID);
- date di creazione, ultima modifica e scadenza;
- stati EPP (`clientTransferProhibited`, `serverHold`, `pendingDelete`...);
- nameserver;
- DNSSEC (`secureDNS.delegationSigned`).

Il server RDAP del registro si trova con il **bootstrap di IANA**
(`https://data.iana.org/rdap/dns.json`, RFC 9224): si sceglie la voce con il
suffisso più lungo, preferendo le URL https. Il bootstrap resta in memoria
nel processo del plugin per 24 ore; se l'aggiornamento fallisce si continua a
usare la copia scaduta. Poi si chiede `GET <server>/domain/<dominio>`.

**Il dominio interrogato.** Il nome viene validato (etichette di 1–63
caratteri `a-z`, `0-9`, `-`, almeno due etichette, TLD alfabetico o `xn--`,
al massimo 253 caratteri; niente URL, IP, porte, underscore) e gli IDN
diventano punycode. Un sottodominio si riduce al dominio registrato: il
suffisso pubblico ICANN più lungo della Public Suffix List, più
un'etichetta (`shop.example.co.uk` → `example.co.uk`). I suffissi privati
della lista (`github.io`, `blogspot.com`) non contano: per il registro
`utente.github.io` è `github.io`.

Le richieste passano da `netguard` (al massimo 5 redirect, metadata cloud e
link-local bloccati). Bootstrap di al massimo 4 MiB, risposta RDAP di al
massimo 1 MiB: oltre, è un errore.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `domain` | stringa | — | Dominio da verificare. Vuoto = dalla porta `domain` |
| `domain_path` | stringa | — | Campo da cui leggerlo se in ingresso arriva un oggetto |
| `warn_days` | intero | 30 | Giorni prima della scadenza da cui `expiry` diventa `medium`, 1–365 |
| `timeout_ms` | intero | 30000 | Dell'intera esecuzione, massimo 120000 |

Campi sconosciuti, valori fuori scala e domini non validi vengono rifiutati
con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `domain` | `any` | Dominio (stringa o oggetto, vedi `domain_path`) |
| uscita `result` | `rdapdomain` | Esito completo, emesso sempre |
| uscita `findings` | `findings` | Finding `domain` |

`result` contiene `domain` (il dominio registrato), `queried` (il nome
indicato, se diverso), `rdap_server` (schema e host), `found`, `registrar`,
`registrar_iana_id`, `created`, `updated`, `expires`, `days_to_expiry`,
`status` (come li riporta il registro), `status_epp` (in forma EPP,
ordinati), `nameservers` (minuscoli, ordinati, al massimo 20), `dnssec`
(`true`, `false` o `null` se non dichiarato), `findings` ed `error`.

**Quando l'uscita `findings` non c'è.** Se il bootstrap non si scarica, il
TLD non ha un server RDAP, o il registro risponde con un errore diverso da
404 (429, 5xx, JSON non valido, risposta oltre il limite), il nodo non
fallisce: `result` riporta `error` e `findings` non viene emessa. Un 404 è
invece un esito: il dominio non è registrato.

La UI è una tabella con le colonne `check`, `value`, `severity`, `detail`.

## Finding

Asset: il dominio registrato, in minuscolo e in punycode.

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `domain` | `expiry` | `high` | Scaduto, in cancellazione (`pendingDelete`, `redemptionPeriod`) o non trovato nel registro (404) |
| `domain` | `expiry` | `medium` | Scade entro `warn_days` giorni |
| `domain` | `expiry` | `info` | Scadenza più lontana, o non pubblicata dal registro |
| `domain` | `dnssec` | `low` | `delegationSigned: false` |
| `domain` | `dnssec` | `info` | Il registro non dichiara `secureDNS.delegationSigned` |
| `domain` | `transfer-lock` | `low` | Né `clientTransferProhibited` né `serverTransferProhibited` |

`expiry` è **sempre** emesso, anche quando tutto è in ordine: il titolo
contiene la data di scadenza (`Dominio example.com in scadenza il 2027-03-04`),
così che un rinnovo risulti come finding "cambiato" e non passi inosservato.
I giorni mancanti stanno solo in `result`, non nel finding, per non
cambiarlo a ogni run. Evidence di `expiry`: `expires`, `created`,
`registrar`.

Un dominio firmato con DNSSEC e con il blocco dei trasferimenti attivo
produce solo `expiry`.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Scadenza del dominio aziendale

```json
{"domain": "example.com", "warn_days": 60}
```

Controllo periodico di un dominio. `expiry` è sempre emesso: `info` finché
la scadenza è lontana, `medium` negli ultimi 60 giorni, `high` a dominio
scaduto o in cancellazione. La tabella riporta registrar, date, stati,
nameserver e DNSSEC; [markdown-report](markdown-report.md) riassume i
finding per gravità e `notify` consegna il report.

```
rdap-domain ──findings──▶ markdown-report ──report──▶ notify
```

### Scadenze di un elenco di domini

```json
{"domain_path": "domain", "warn_days": 45}
```

Un nodo [csv](../PLUGINS.md) con colonna `domain` itera riga per riga, quindi
`rdap-domain` gira una volta per dominio leggendo il nome dal campo
`domain`; `collect` raccoglie i risultati e
[markdown-report](markdown-report.md) ne fa un report unico.

```
csv (colonna domain) ──out──▶ rdap-domain ──findings──▶ collect ──▶ markdown-report
```

### Dal nome di un sito al dominio registrato

```json
{"timeout_ms": 60000}
```

Un nodo `constant` con `value: "www.example.com"` manda il nome del sito:
il plugin lo riduce al dominio registrato (`example.com`, riportato in
`result.domain`, con il nome originale in `queried`) e interroga il suo
registro. Il timeout di 60 secondi aiuta con i registri lenti; i finding
finiscono nel report.

```
constant (www.example.com) ──out──▶ rdap-domain ──findings──▶ markdown-report
```

## Limiti

- Si interroga solo il registro (thin/thick secondo il TLD), non il server
  RDAP del registrar indicato nei link della risposta: per i TLD in cui il
  registro pubblica pochi dati, registrar e stati possono mancare.
- Diversi ccTLD non offrono RDAP o non sono nel bootstrap di IANA (es. `.de`):
  per loro il nodo riporta un errore e nessun finding.
- Alcuni registri non pubblicano la scadenza o gli stati: `expiry` diventa
  `info` "non pubblicata" e `transfer-lock` può essere un falso positivo
  (il dettaglio lo segnala quando non ci sono stati).
- La Public Suffix List è quella compilata con `golang.org/x/net`: un
  suffisso aggiunto di recente può non essere riconosciuto.
- La cache del bootstrap vive nel processo del plugin: si perde a ogni
  riavvio, e non viene condivisa fra plugin.
- Rate limit dei registri: molti domini dello stesso TLD in rapida
  successione possono ricevere 429. In quel run non si emettono finding.

## Sicurezza

- Al dominio non arriva traffico: si interrogano solo il bootstrap di IANA e
  il server RDAP del registro.
- Le richieste passano da `netguard` (al massimo 5 redirect): metadata cloud
  e link-local sono sempre bloccati, le reti private con
  `NETGUARD_BLOCK_PRIVATE=1`.
- Il server RDAP non è configurabile dal nodo: lo sceglie il bootstrap di
  IANA (vedi sotto).

## Variabili d'ambiente

`RDAP_DOMAIN_BOOTSTRAP_URL` sostituisce la URL del bootstrap di IANA (il file
`dns.json` intero) ed esiste per i test: non è nella config del nodo, dove
permetterebbe di indicare un server RDAP qualunque. Va elencata in
`PLUGIN_ENV_ALLOW`. `NETGUARD_BLOCK_PRIVATE` vale come per gli altri plugin
di rete.

## Plugin collegati

- [dns-mail](dns-mail.md): i record DNS di posta e certificati dello stesso
  dominio.
- [subdomain-enum](subdomain-enum.md): i sottodomini noti del dominio.
- [tls-check](tls-check.md): la scadenza dei certificati, l'altra scadenza
  da non mancare.
- [markdown-report](markdown-report.md): per farne un report.
