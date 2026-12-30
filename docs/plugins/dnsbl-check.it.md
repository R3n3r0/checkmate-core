# dnsbl-check

Categoria `scan`, binario `dnsbl-check` (`plugins/dnsbl`), runtime
subprocess. Non richiede comandi di sistema né chiavi API: bastano un rootfs
base e un resolver DNS che le liste accettino (vedi
[Spamhaus e i resolver pubblici](#spamhaus-e-i-resolver-pubblici)).

## Cosa fa

Controlla IP e domini contro liste **DNSBL** (DNS blocklist). Per l'IP
`192.0.2.1` e la lista `zen.spamhaus.org` risolve
`1.2.0.192.zen.spamhaus.org`: una risposta `127.0.0.x` vuol dire "elencato",
NXDOMAIN "non elencato".

- **IPv4**: ottetti al contrario.
- **IPv6**: formato nibble, cioè le 32 cifre esadecimali al contrario
  separate da punti (`2001:db8::1` →
  `1.0.0.0.….8.b.d.0.1.0.0.2.<lista>`).
- **Domini**: per nome sulle liste di domini (`bad.example.dbl.spamhaus.org`).

Le query DNS passano da un `net.Resolver` puro di Go che si connette ai server
DNS di sistema attraverso il Dialer di netguard. Gli IP non pubblici (reti
private, loopback, CGNAT, link-local) non vengono mai mandati alle liste:
saltati, e citati in `summary.skipped`.

## Ingresso

| Porta | Tipo | Contenuto |
|---|---|---|
| `assets` | `any` | IP o domini: una stringa (anche più valori separati da virgole o spazi), una lista, oggetti con un campo `host`, `ip`, `asset`, `domain` o `address`, il `result` di nmap-scan |
| `findings` | `findings` | Finding da cui prendere gli asset (il campo `asset`; da una URL si prende l'host). Passano a valle invariati |

Serve almeno una delle due.

## Configurazione

| Campo | Tipo | Default | Note |
|---|---|---|---|
| `ip_lists` | lista di stringhe | `zen.spamhaus.org`, `bl.spamcop.net`, `b.barracudacentral.org` | Massimo 20. Una lista vuota esplicita (`[]`) spegne il controllo degli IP |
| `domain_lists` | lista di stringhe | `dbl.spamhaus.org` | Massimo 20. `[]` spegne il controllo dei domini |
| `resolve_hostnames` | booleano | false | Per gli asset che sono nomi, controlla anche fino a 4 loro IP sulle liste di IP |
| `max_assets` | intero | 100 | 1–1000. Oltre, errore |
| `concurrency` | intero | 8 | 1–32 query in parallelo |
| `query_timeout_ms` | intero | 3000 | 1–10000 per query |
| `timeout_ms` | intero | 120000 | Massimo 120000 |

## Codici di risposta

| Lista | Codice | Significato | Gravità |
|---|---|---|---|
| `zen.spamhaus.org` | `127.0.0.2` | SBL: sorgente di spam verificata | high |
| | `127.0.0.3` | SBL CSS: spam a basso volume | medium |
| | `127.0.0.4`–`.7` | XBL: host compromesso o infetto | high |
| | `127.0.0.9` | DROP: rete dirottata o criminale | high |
| | `127.0.0.10`, `.11` | PBL: range per utenti finali, non per server di posta | medium |
| `dbl.spamhaus.org` | `127.0.1.2` | dominio di spam | medium |
| | `127.0.1.4`, `.5`, `.6` | phishing, malware, C&C di botnet | high |
| | `127.0.1.102`, `.103` | dominio legittimo abusato (spam, redirector) | medium |
| | `127.0.1.104`–`.106` | dominio legittimo abusato (phishing, malware, C&C) | high |
| Altre liste | `127.0.0.2`–`127.255.255.254` | elencato | medium |

Con più codici vince la gravità più alta. Le liste con nome
`*.zen.dq.spamhaus.net` e `*.dbl.dq.spamhaus.net` (Data Query Service con
chiave nel nome) usano le stesse tabelle.

**Errori, mai "elencato":**

| Risposta | Significato |
|---|---|
| `127.255.255.252` | Spamhaus: errore di digitazione nella zona |
| `127.255.255.254` | Spamhaus: query da un resolver pubblico o aperto, rifiutata |
| `127.255.255.255` | Spamhaus: troppe query |
| altri `127.255.255.x` | codice di errore della lista |
| `127.0.1.255` su una lista Spamhaus | la DBL non accetta query per IP |
| `127.0.0.1` | non è un codice di elenco |
| un indirizzo fuori da `127.0.0.0/8` | non è una risposta DNSBL: di solito un resolver che riscrive NXDOMAIN |

Questi esiti, come un timeout o un SERVFAIL, rendono il controllo
**incompleto**: la riga di `result` ha `status` `refused` o `error`, e
l'uscita `findings` manca.

## Uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| `findings` | `findings` | I finding in ingresso più i finding `reputation`. Assente se una query è fallita o è stata rifiutata |
| `matched` | `findings` | Solo i finding `reputation`, emessa solo se ce n'è almeno uno |
| `unchecked` | `findings` | I finding in ingresso invariati, solo quando `findings` manca |
| `result` | `any` | Una riga per asset, IP e lista: `asset`, `query` (IP o dominio interrogato), `list`, `status` (`listed`, `not-listed`, `refused`, `error`), `codes`, `severity`, `meaning`, `error` |
| `summary` | `any` | `assets`, `invalid`, `skipped`, `queries`, `listed`, `not_listed`, `refused`, `errors`, `ip_lists`, `domain_lists`, `source_ok`, `warnings` |

## Finding

- `kind`: `reputation`
- `key`: `dnsbl/<lista>` (`dnsbl/zen.spamhaus.org`)
- `asset`: l'IP o il dominio in forma canonica (IP normalizzato, dominio in
  minuscolo senza punto finale). Per un nome con `resolve_hostnames`, il
  nome. Gli IP elencati sono in `evidence.ips`
- `severity`: dalla tabella, medium o high
- `title`: `<asset> elencato nella DNSBL <lista>`
- `evidence`: `list`, `codes`, `meaning`, `ips`
- `references`: `https://check.spamhaus.org/` per le liste Spamhaus

I finding in ingresso passano invariati. Le regole del passaggio sono in
[kev-check: Passaggio dei finding e proprietà](kev-check.md#passaggio-dei-finding-e-proprietà).
Un finding `reputation` si risolve quando un run completo non lo trova più,
cioè quando l'asset è stato tolto dalla lista.

## Spamhaus e i resolver pubblici

Spamhaus rifiuta le query che arrivano da resolver pubblici (8.8.8.8, 1.1.1.1,
9.9.9.9) e da volumi alti senza registrazione: risponde `127.255.255.254` o
`127.255.255.255`. Se l'host usa uno di quei resolver, **ogni run è
incompleto** e `findings` non esce mai. Le soluzioni:

- un resolver ricorsivo proprio (unbound, bind) sulla macchina o in rete;
- il Data Query Service di Spamhaus (gratuito sotto certe soglie), con la
  lista `<chiave>.zen.dq.spamhaus.net`. La chiave finisce nel nome della
  query e quindi nella config del nodo, che è salvata in chiaro: valutare se
  è accettabile;
- togliere le liste Spamhaus da `ip_lists` e `domain_lists`.

`b.barracudacentral.org` richiede la registrazione gratuita dell'IP del
resolver presso Barracuda. Senza, può non rispondere: le query vanno in
timeout e il controllo è incompleto.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Reputazione dei server di posta

```json
{"ip_lists": ["zen.spamhaus.org", "bl.spamcop.net"], "domain_lists": [], "resolve_hostnames": true}
```

Un nodo [csv](../PLUGINS.md) con una colonna `host` (`mail.example.com`,
`mx2.example.com`) manda i server di posta uno alla volta sulla porta
`assets`. Con `resolve_hostnames` ogni nome viene risolto e fino a 4 suoi IP
vengono controllati su Spamhaus ZEN e SpamCop; `domain_lists: []` spegne il
controllo dei nomi sulla DBL. Un IP elencato apre un finding `reputation`
che esce anche su `matched`, e solo allora `notify` gira.

```
csv (colonna host) ──out──▶ dnsbl-check (assets) ──matched──▶ notify (porta findings)
```

### Sottodomini nelle liste di phishing e malware

```json
{"ip_lists": [], "domain_lists": ["dbl.spamhaus.org"]}
```

[subdomain-enum](subdomain-enum.md) manda un sottodominio alla volta, e
`dnsbl-check` interroga solo la Spamhaus DBL: domini usati per spam,
phishing, malware o C&C di botnet, anche legittimi ma abusati. Nella tabella
c'è una riga per nome, con `meaning` quando è elencato.

```
subdomain-enum ──subdomain──▶ dnsbl-check (assets) ──matched──▶ notify (porta findings)
```

### Reputazione degli host di una scansione

```json
{"concurrency": 4, "query_timeout_ms": 5000}
```

Gli asset arrivano dai finding di [nmap-scan](nmap-scan.md) sulla porta
`findings`, e vengono controllati sulle liste di default con meno query in
parallelo e più tempo per ciascuna, utile con un resolver lento. I finding
della scansione passano invariati, con in più i `reputation`, verso
[markdown-report](markdown-report.md).

```
nmap-scan ──findings──▶ dnsbl-check ──findings──▶ markdown-report
```

## Limiti

- Le liste non hanno chiave API: il plugin non ha `api_key_env`.
- Nessuna lettura dei record TXT con il motivo dell'elenco.
- La PBL elenca range di indirizzi per utenti finali: per un server di posta
  è un problema, per un server web no. La gravità è medium.
- I domini si interrogano con il nome così com'è (`www.example.com` →
  `www.example.com.dbl.spamhaus.org`): quale livello del nome risulti
  elencato dipende dalla lista.

## Sicurezza

- Al bersaglio non arriva traffico: le query vanno solo ai server DNS, e il
  nome interrogato rivela alla lista l'IP o il dominio controllato.
- Gli IP non pubblici non vengono mai mandati alle liste.
- Le connessioni verso i server DNS passano da `netguard`: metadata cloud e
  link-local sono sempre bloccati, le reti private con
  `NETGUARD_BLOCK_PRIVATE=1`.
- Con il Data Query Service di Spamhaus la chiave sta nel nome della lista,
  quindi nella config del nodo, salvata in chiaro.

## Plugin collegati

- [asn-lookup](asn-lookup.md), [threat-intel](threat-intel.md),
  [shodan-host](shodan-host.md): rete, minacce ed esposizione degli stessi
  asset, con gli stessi ingressi.
- [smtp-check](smtp-check.md) e [dns-mail](dns-mail.md): la configurazione
  dei server e dei record di posta.
- [subdomain-enum](subdomain-enum.md): per scoprire i nomi da controllare.
