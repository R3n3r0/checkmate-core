# finding-correlate

Categoria `transform`, binario `finding-correlate` (`plugins/correlate`),
runtime subprocess. Non fa connessioni di rete: lavora sui finding arrivati
dai nodi a monte. Basta un rootfs base.

## Cosa fa

Raggruppa i finding in **issue** secondo regole di correlazione e per ogni
issue emette un finding `correlation`. Una regola sceglie un **ambito**, che
divide i finding in gruppi, e delle **condizioni** che il gruppo deve
soddisfare:

| Ambito | Gruppo | Asset del finding | Key |
|---|---|---|---|
| `asset` | stesso host (`https://web.example.com` e `web.example.com` sono lo stesso) | l'host | `<regola>/<host>` |
| `port` | stesso host e stessa porta (`port`, o quella della URL) | l'host, `port` impostato | `<regola>/<host>/<porta>` |
| `cve` | stessa CVE (cercata nella Key: `CVE-2024-6387`, `Debian/openssl/CVE-2024-0727`), su qualunque asset | la CVE | `<regola>/<CVE>` |

Per `cve` l'asset del finding è la CVE stessa: la issue riguarda molti asset,
che stanno in `evidence.assets`.

## Regole incluse

| Regola | Ambito | Quando | Gravità |
|---|---|---|---|
| `service-stack` | port | Sulla stessa porta un `open-port` o `service-banner` e almeno un altro kind, con almeno un finding di gravità ≥ low | la massima dei membri |
| `kev-exposed` | port | `open-port` + una `cve`/`package-vuln` con `evidence.kev` vero | critical |
| `admin-exposed-vulnerable` | port | `open-port` su una porta di amministrazione (22, 23, 139, 445, 2375, 2376, 3389, 5900, 5985, 5986, 6443, 9090, 10250) + una `cve` ≥ high | critical |
| `db-exposed-unauth` | port | `open-port` su una porta di database (1433, 1521, 2375, 2379, 3306, 5432, 5984, 6379, 8086, 9042, 9200, 9300, 10250, 11211, 27017) + `db-exposure` ≥ high | critical |
| `tls-expired-no-hsts` | asset | `tls-certificate` `expiry`/`expiry:*` ≥ medium + `http-header` `strict-transport-security` ≥ low | almeno high |
| `legacy-tls-no-hsts` | asset | `tls-protocol` `tls1.0`/`tls1.1`/`ssl*` ≥ low + HSTS mancante | la massima dei membri, alzata di un livello |
| `mail-spoofing` | asset | `dns-mail` `spf`/`spf-all` ≥ low + `dns-mail` `dmarc` ≥ low | almeno high |
| `secrets-and-db` | asset | `http-exposure` di segreti (`/.env*`, `/.git/*`, `*.sql*`, `/backup*`, `/dump*`) ≥ medium + un `db-exposure` o `open-port` su una porta di database | critical |
| `cleartext-auth` | asset | Almeno due kind fra Telnet aperto (`open-port` `tcp/23`), `ftp` `cleartext-only`/`anonymous-login`, `smtp` `auth-cleartext`/`starttls-missing`, `snmp` `community/*` | la massima, alzata di un livello |
| `cve-spread` | cve | La stessa CVE su almeno 3 asset (`cve_spread_min_assets`) | la massima dei membri |
| `secret-in-production` | secret | Lo stesso segreto (stessa impronta `evidence.hash` di `secretmask`) in un `js-secret` di [js-secrets](js-secrets.md) e in un `code-secret` di [repo-scan](repo-scan.md) o [iac-scan](iac-scan.md) (solo con l'impronta del segreto vero, non della riga redatta) | critical |

Le regole stanno in `plugins/correlate/rules.json`, nello stesso formato
delle regole dell'utente.

## Il DSL delle regole

Una regola è un oggetto JSON. Nessun campo viene valutato come codice: le
condizioni sono confronti fra valori.

```json
{
  "name": "epss-alto-esposto",
  "title": "CVE con EPSS alto su un servizio esposto",
  "detail": "Testo libero, finisce nel dettaglio del finding.",
  "scope": "port",
  "all": [
    {"kind": "open-port"},
    {"kind": "cve", "min_severity": "medium", "evidence": {"epss": {"gte": 0.5}}}
  ],
  "none": [{"kind": "http-header"}],
  "severity": "critical",
  "references": ["https://www.first.org/epss/"]
}
```

| Campo | Significato |
|---|---|
| `name` | Minuscole, cifre e trattini, al massimo 63 caratteri. Entra nella Key: cambiarlo crea finding nuovi. Un nome uguale a una regola inclusa la sostituisce |
| `title`, `detail` | Titolo (obbligatorio, ≤ 200) e spiegazione |
| `scope` | `asset`, `port`, `cve` o `secret` (stessa impronta `secretmask` di un `js-secret` o `code-secret`; l'asset della issue è `secret/<impronta>`) |
| `all` | Ogni condizione deve essere soddisfatta da almeno un finding del gruppo |
| `any` | Almeno una condizione deve essere soddisfatta da almeno un finding |
| `none` | Nessun finding del gruppo deve soddisfare queste condizioni |
| `min_kinds` | Kind diversi minimi fra i membri |
| `min_assets` | Host diversi minimi fra i membri (utile con `cve`) |
| `min_members` | Membri minimi (default 1) |
| `severity` | Gravità minima della issue: la alza, non la abbassa mai |
| `raise` | Livelli di cui alzare la gravità (0–4), dopo `severity` |
| `references` | URL http(s), al massimo 10 |

I **membri** sono i finding del gruppo che soddisfano almeno una condizione di
`all` o di `any`. Serve almeno una condizione in `all` o in `any`.

Una **condizione** vale per un finding se valgono tutti i campi presenti:

| Campo | Confronto |
|---|---|
| `kind`, `key`, `asset` | Un glob o una lista di glob (`*`, `?`), senza distinzione di maiuscole. `asset` si confronta anche con l'host della URL |
| `severity` | Una gravità o una lista, uguaglianza |
| `min_severity`, `max_severity` | Gravità compresa fra i due estremi |
| `port` | Lista di porte (la porta del finding, o quella della URL) |
| `evidence` | Oggetto percorso → confronto, al massimo 10 percorsi. Il percorso è a punti (`cvss`, `kev.dateAdded`) |

Confronti su `evidence`: un valore semplice è un'uguaglianza (`true`/`false`
per verità: un oggetto KEV non vuoto vale `true`; numeri per valore; testi
senza maiuscole). Altrimenti un oggetto con uno o più operatori, tutti
obbligatori:

| Operatore | Valore | Vale se |
|---|---|---|
| `exists` | `true`/`false` | Il campo c'è (non nullo) / non c'è |
| `truthy` | `true`/`false` | Il campo è vero (`true`, `"yes"`, numero ≠ 0, oggetto non vuoto) / no |
| `eq`, `ne` | qualunque | Uguale / diverso (o assente) |
| `gt`, `gte`, `lt`, `lte` | numero | Confronto numerico; un campo non numerico non vale |
| `glob` | testo | Il campo, come testo, corrisponde al glob |
| `in` | lista | Uguale a uno dei valori (al massimo 30) |

Limiti: 50 regole dell'utente, 20 condizioni per lista, 30 pattern per campo
di 200 caratteri al massimo, 100 porte per condizione. Operatori o campi
sconosciuti, gravità non valide e porte fuori da 1–65535 vengono rifiutati
con un errore che indica la regola.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `rules` | lista | — | Regole dell'utente (vedi sopra) |
| `disable` | lista di testi | — | Regole incluse da non applicare |
| `cve_spread_min_assets` | intero | 3 | Asset minimi per `cve-spread` (2–10000) |
| `expected_inputs` | intero | 1 | Ingressi che devono arrivare perché il nodo emetta `findings` (0–3) |

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `findings` | `findings` | Finding da correlare (obbligatorio) |
| ingresso `findings_b`, `findings_c` | `findings` | Altri rami |
| uscita `issues` | `issues` | Una voce per issue: `rule`, `scope`, `asset`, `port`, `key`, `fingerprint`, `title`, `severity`, `base_severity`, `members` (fino a 200, con `fingerprint`, `asset`, `kind`, `key`, `severity`, `title`), `member_count` |
| uscita `findings` | `findings` | Un finding `correlation` per issue |

I finding `correlation` in ingresso vengono ignorati. L'uscita è ordinata per
gravità decrescente, poi nell'ordine delle regole e dei gruppi. La UI è una
tabella con `severity`, `rule`, `asset`, `members`, `title`.

## Finding

Kind `correlation`, Key `<regola>/<gruppo>` come nella tabella degli ambiti.

| Campo | Contenuto |
|---|---|
| `severity` | La massima dei membri, poi `severity` e `raise` della regola |
| `title` | `<titolo della regola>: <host>[ porta <n>]` o `: <CVE>` |
| `detail` | La spiegazione della regola e i primi 10 membri |
| `evidence` | `rule`, `scope`, `members` (impronte ordinate, fino a 200; `members_truncated` oltre), `member_count`, `kinds`, `assets` (fino a 50), `asset_count`, `base_severity`, `raised` |
| `references` | Quelle della regola |

**Proprietà.** Il nodo emette solo i propri finding `correlation`; i membri
non vengono riemessi e restano del nodo che li ha prodotti, con la loro
storia. Una issue si risolve quando la regola non vale più (un membro è
stato corretto), e diventa "cambiata" quando cambia la gravità.

**Quando l'uscita `findings` non c'è.** Con meno ingressi di
`expected_inputs`, o oltre 10000 finding in ingresso, il nodo emette `issues`
ma non `findings`, e lo dice in `warning`. Una catena come `db-exposed-unauth`
mette insieme due plugin: se `db-exposure` non ha guardato in questo run, la
issue non deve risolversi. Con i due scanner su `findings` e `findings_b`,
`expected_inputs: 2`.

## Esempi di workflow

Catena porta aperta + database senza autenticazione:

```
nmap-scan ──findings──▶ finding-correlate.findings     (expected_inputs: 2)
db-exposure ──findings──▶ finding-correlate.findings_b
finding-correlate ──findings──▶ notify (min_severity: high)
```

Campagna: la stessa CVE su molti host di un CSV:

```
csv ──▶ nmap-scan ──result──▶ cve-lookup ──findings──▶ collect ──out──▶ finding-correlate ──issues──▶ template ──▶ notify
```

Correlazione, poi punteggio e piano:
`finding-correlate ──findings──▶ risk-score` (le issue critiche alzano il
punteggio dell'asset, perché sono finding come gli altri).

## Limiti

- Le regole vedono solo i finding di questo run: una catena fra un finding di
  oggi e uno della settimana scorsa non si forma.
- L'ambito `port` richiede una porta: i finding senza `port` e con un asset
  che non è una URL non entrano in nessun gruppo di porta.
- `cve-spread` conta gli host distinti, non i servizi: la stessa CVE su due
  porte dello stesso host vale un asset.

## Vedi anche

[risk-score](risk-score.md) per il punteggio dopo la correlazione,
[finding-filter](finding-filter.md) per le eccezioni,
[collect](collect.md) per correlare i finding di un ciclo,
[jira-ticket](jira-ticket.md) per un ticket per issue.
