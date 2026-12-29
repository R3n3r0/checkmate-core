# subdomain-enum

Categoria `scan`, binario `subdomain-enum` (`plugins/subdomains`), runtime
subprocess. Non richiede comandi di sistema né chiavi API: basta un rootfs
base con i certificati CA, perché crt.sh è in https.

## Cosa fa

Enumerazione **passiva** dei sottodomini dai log di Certificate
Transparency, tramite crt.sh
(`https://crt.sh/?q=%25.<dominio>&output=json`). Ogni certificato pubblico
emesso per un nome lo rende noto, anche se quel nome non è in nessun DNS
pubblico. Al bersaglio non arriva traffico, salvo la risoluzione DNS
facoltativa.

- Il dominio viene validato in modo stretto: label DNS, almeno un punto,
  niente IP né wildcard. Viene portato in minuscolo, senza punto finale.
- I nomi di `name_value` e `common_name` passano in minuscolo, senza `*.` né
  punto finale. Restano solo gli hostname validi che sono il dominio stesso
  o finiscono con `.<dominio>`: così cadono le email, gli altri domini e i
  nomi come `evil-example.com`.
- I nomi vengono deduplicati e ordinati, con il numero di certificati, il
  primo `not_before`, l'ultimo `not_after` e il suo emittente.
- Con `resolve`, ogni nome viene risolto con il resolver di sistema, con un
  limite di concorrenza e 5 secondi per nome (al massimo 16 indirizzi).
  I nomi che non risolvono restano, con `resolved: false`.

La UI è una tabella con le colonne `name`, `resolved`, `addresses`,
`certificates`, `last_not_after`.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `domain` | stringa | — | es. `example.com`. Vuoto = preso dalla porta `domain` |
| `domain_path` | stringa | — | Campo da cui leggerlo se in ingresso arriva un oggetto |
| `resolve` | booleano | false | Risolve ogni nome |
| `concurrency` | intero | 10 | 1–50 risoluzioni in parallelo |
| `max_results` | intero | 500 | 1–1000, il limite di iterazioni dell'engine. I nomi oltre vengono scartati, con un avviso |
| `exclude_expired` | booleano | false | Ignora i certificati scaduti (`exclude=expired` su crt.sh) |
| `iterate` | booleano | true | Un giro a valle per sottodominio |
| `timeout_ms` | intero | 60000 | Dell'intera esecuzione, massimo 120000 |

Valori fuori scala e domini non validi vengono rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `domain` | `any` | Dominio (stringa o oggetto, vedi `domain_path`) |
| uscita `subdomain` | `host` | Con `iterate` attivo: il nome del giro corrente (stringa) |
| uscita `subdomains` | `any` | Tutti i nomi: `name`, `certificates`, `first_seen`, `last_not_after`, `issuer`, e con `resolve` anche `resolved` e `addresses` |
| uscita `count` | `number` | Numero di sottodomini |
| uscita `findings` | `findings` | Un finding per nome |

Con `iterate` attivo l'engine esegue i nodi a valle una volta per nome, e a
valle arriva solo la porta `subdomain`. I finding vengono comunque
registrati dal risultato del nodo. Per passare a valle le liste intere
(`subdomains`, `findings`), impostare `iterate: false`.

Il nome arriva come stringa, quindi [nmap-scan](nmap-scan.md),
[tls-check](tls-check.md), [ssh-audit](ssh-audit.md), [reach](reach.md) e i
plugin con ingresso `assets` ([dnsbl-check](dnsbl-check.md),
[asn-lookup](asn-lookup.md), [threat-intel](threat-intel.md)) lo usano senza
`host_path`.

## Finding

Asset: il dominio interrogato.

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `subdomain` | il nome, es. `api.example.com` | `info` | Nome presente nei log di Certificate Transparency |

`evidence`: `source`, `certificates`, `first_seen`, `last_not_after`, e con
`resolve` anche `resolved` e `addresses`. `references`: la ricerca del nome
su crt.sh.

Confrontati con il run precedente, i finding fanno emergere i sottodomini
nuovi: è l'uso principale di questo plugin in una scansione continua.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Nuovi sottodomini da tenere d'occhio

```json
{"domain": "example.com", "exclude_expired": true, "iterate": false}
```

Solo i nomi con un certificato ancora valido, passati a valle tutti
insieme. Ogni nome è un finding `subdomain` `info`: un sottodominio mai
visto compare come finding nuovo rispetto al run precedente.
[markdown-report](markdown-report.md) li riassume.

```
subdomain-enum (iterate: false) ──findings──▶ markdown-report
```

### Certificati TLS di ogni sottodominio

```json
{"domain": "example.com", "exclude_expired": true, "max_results": 200}
```

Ogni nome va da solo a [tls-check](tls-check.md), che ne controlla
certificato, scadenza e versioni TLS; `collect` raccoglie i risultati di
tutti i giri per un report unico.

```
subdomain-enum ──subdomain──▶ tls-check (host) ──findings──▶ collect ──▶ markdown-report
```

### Porte e servizi dei sottodomini

```json
{"domain": "example.com", "resolve": true, "concurrency": 20, "max_results": 100}
```

Con `resolve` la tabella dice quali nomi esistono ancora nel DNS e con quali
indirizzi. A valle passano comunque tutti i nomi, anche quelli che non
risolvono: [nmap-scan](nmap-scan.md) e [cve-lookup](cve-lookup.md) girano una
volta per nome. Il limite di 100 nomi tiene sotto controllo la durata, perché
ogni giro è una scansione.

```
subdomain-enum ──subdomain──▶ nmap-scan ──result──▶ cve-lookup ──findings──▶ collect ──▶ markdown-report
```

## Limiti

- crt.sh è un servizio gratuito e spesso sovraccarico: un 502/503 o un
  timeout fanno fallire il nodo. Va ripetuto più tardi.
- Per domini molto grandi la risposta può superare i 32 MiB: il plugin
  tiene ciò che ha letto fino al tetto e lo segnala in `warnings`.
- I log CT contengono solo i nomi che hanno avuto un certificato pubblico:
  nomi interni, o coperti solo da un wildcard, non compaiono. Un wildcard
  `*.example.com` diventa `example.com`.
- Un nome che non risolve non è per forza dismesso: può esistere solo in un
  DNS interno.
- La porta `subdomains` ha i nomi nel campo `name`: i plugin con ingresso
  `assets` non lo leggono, quindi con `iterate: false` vanno collegati alla
  porta `subdomain` di un nodo con `iterate` attivo.

## Sicurezza

- Al bersaglio non arriva traffico: si interroga solo crt.sh. Con
  `resolve`, le query vanno al resolver di sistema.
- La richiesta a crt.sh passa da `netguard`: metadata cloud e link-local
  sono sempre bloccati, le reti private con `NETGUARD_BLOCK_PRIVATE=1`.
- `SUBDOMAINS_CRTSH_URL` sostituisce la URL di crt.sh. Esiste per i test e
  non è nella config del nodo.

## Plugin collegati

- [tls-check](tls-check.md), [nmap-scan](nmap-scan.md),
  [http-headers](http-headers.md): per controllare i servizi dei nomi
  trovati.
- [dnsbl-check](dnsbl-check.md), [threat-intel](threat-intel.md),
  [asn-lookup](asn-lookup.md): reputazione e rete dei nomi trovati.
- [rdap-domain](rdap-domain.md), [dns-mail](dns-mail.md): la registrazione
  e i record di posta del dominio.
