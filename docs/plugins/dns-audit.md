# dns-audit

Categoria `scan`, binario `dns-audit` (`plugins/dnsaudit`), runtime
subprocess. Non richiede comandi di sistema: basta un rootfs base. Senza un
`resolver` in configurazione, nel rootfs serve `/etc/resolv.conf`.

## Cosa fa

Trova i nameserver autoritativi di un dominio (l'apice di una zona) e li
interroga direttamente, uno per uno.

Prima di tutto controlla che la rete dello scanner non intercetti il DNS.
Alcuni router, VPN e firewall con un "DNS proxy" rispondono loro a ogni query
sulla porta 53, qualunque sia l'indirizzo di destinazione: i nameserver del
dominio sembrerebbero tutti lame, o senza AXFR, o con il DNSSEC rotto. Il
plugin manda una query a `192.0.2.53`, un indirizzo della rete di
documentazione TEST-NET-1 (RFC 5737) che su Internet non esiste. Se arriva
una risposta, la rete intercetta: `result.dns_intercepted` vale `true`,
nessun altro controllo si fa, il quadro è incompleto e l'uscita `findings`
non emette. Va lanciato da un'altra rete.

I controlli:

- **delega** (`delegation`): ogni nameserver elencato negli NS deve
  rispondere con autorità (flag AA e SOA della zona). Un nameserver che
  risponde senza autorità o con REFUSED/SERVFAIL, che non risponde affatto, o
  il cui nome non ha indirizzi è una *lame delegation*. Si segnalano anche un
  solo nameserver e nameserver tutti nella stessa rete (stessa /24 IPv4 o /48
  IPv6, senza consultare l'ASN);
- **trasferimento di zona** (`axfr`): una richiesta AXFR in TCP a ogni
  nameserver autoritativo. Se il server manda la zona, il plugin conta i
  record (fino a `axfr_max_records`) e tiene al massimo cinque nomi
  d'esempio; il resto non viene conservato né riportato;
- **resolver ricorsivo aperto** (`open-resolver`): a ogni nameserver si
  chiede, con il bit RD, l'indirizzo di un nome di un'altra zona
  (`probe_name`, default `example.com`, `example.net` se il dominio è
  `example.com`). Se risponde con RA e una risposta, risolve per chiunque;
- **wildcard** (`wildcard`): si chiede al primo nameserver autoritativo un
  nome casuale (`checkmate-<16 cifre esadecimali>.<dominio>`). Se risolve
  (A, AAAA o CNAME), la zona ha un wildcard;
- **DNSSEC** (`dnssec`): il DS presso il padre (dal resolver), le DNSKEY e le
  firme RRSIG del DNSKEY e del SOA (dal primo nameserver autoritativo, con il
  bit DO). Si verifica che il DS corrisponda a una DNSKEY (digest e key tag),
  che le firme verifichino crittograficamente con le chiavi della zona, che
  siano nel loro periodo di validità e che non scadano entro
  `rrsig_warn_hours`.

Le query "di servizio" (NS del dominio, indirizzi dei nameserver, DS) vanno
al resolver di sistema o a quello in `resolver`; le query di verifica vanno
ai nameserver, sulla porta 53. Le risposte UDP troncate si ripetono in TCP.
Le query usano `github.com/miekg/dns`.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `domain` | stringa | — | Apice della zona. Accetta anche una URL o un indirizzo email, da cui si ricava il dominio. Vuoto = dal nodo a monte |
| `domain_path` | stringa | — | Campo da cui leggere il dominio se in ingresso arriva un oggetto |
| `resolver` | stringa | resolver di sistema | `ip:porta` o solo `ip` (porta 53) del resolver per le query di servizio. Gli hostname non sono ammessi |
| `checks` | lista | tutti | Fra `delegation`, `axfr`, `open-resolver`, `wildcard`, `dnssec` |
| `probe_name` | stringa | `example.com` | Nome estraneo al dominio usato per la prova di ricorsione. Un nome dentro il dominio è un errore |
| `max_nameservers` | intero | 8 | Nameserver verificati, in ordine alfabetico. Massimo 16 |
| `axfr_max_records` | intero | 100000 | Oltre, il conteggio di un trasferimento concesso si ferma (`truncated`). Massimo 1000000 |
| `rrsig_warn_hours` | intero | 24 | Una firma che scade entro queste ore è "in scadenza". Massimo 1440 (60 giorni) |
| `query_timeout_ms` | intero | 3000 | Timeout di ogni query. Un AXFR può durare fino a quattro volte tanto. Massimo 10000 |
| `timeout_ms` | intero | 60000 | Timeout dell'intera verifica. Massimo 120000 |

Di ogni nameserver si provano al più quattro indirizzi (A e AAAA), finché
uno risponde con autorità.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `domain` | `any` | Dominio da verificare (stringa o oggetto, vedi `domain_path`) |
| uscita `result` | `dnsauditresult` | Esito completo, emesso sempre |
| uscita `findings` | `findings` | Finding `dns-audit` |

`result` contiene:

- `domain`, `resolver` (se indicato), `ns_total` e `ns_truncated`;
- `nameservers`: lista di `{name, addresses, status, reason}`, con `status`
  fra `authoritative`, `lame`, `unreachable` e `unresolved`;
- `axfr`: lista di `{nameserver, server, allowed, reason}` e, se concesso,
  `records`, `truncated`, `sample`;
- `open_resolver`: lista di `{nameserver, server, open}`;
- `wildcard`: `true` o `false`;
- `dnssec`: `{enabled, ds, dnskey, signature_expires}`;
- `dns_intercepted`: `true` se la rete risponde al posto dei nameserver
  (sopra); allora c'è solo questo, con `complete` a `false`;
- `complete`, `errors`, `findings`.

Un errore che impedisce di trarre conclusioni (il resolver non risponde o dà
SERVFAIL, nessun nameserver raggiungibile, una query di wildcard o DNSSEC
fallita, il tempo esaurito a metà) rende il quadro incompleto: `complete`
vale `false`, `errors` dice cosa è fallito e l'uscita `findings` non emette,
così l'host non chiude finding ancora validi. Un AXFR rifiutato o una
connessione TCP chiusa non sono errori: sono il risultato atteso.

La UI è una tabella con le colonne `check`, `ok`, `severity`, `detail`.

## Finding

Kind sempre `dns-audit`, asset il dominio. Le Key con `<ns>` riportano il
nome del nameserver, senza punto finale.

| Key | Severità | Significato |
|---|---|---|
| `axfr/<ns>` | `high` | Il nameserver concede il trasferimento della zona a chiunque. In evidence `records`, `truncated` e al massimo cinque `sample_names` |
| `open-resolver/<ns>` | `medium` | Il nameserver autoritativo risolve anche nomi di altre zone: amplificazione DNS e cache poisoning |
| `lame/<ns>` | `medium` | Nameserver delegato ma non autoritativo, irraggiungibile o senza indirizzi. Il motivo è in evidence (`status`, `reason`) |
| `single-ns` | `low` | Un solo nameserver (RFC 2182 ne vuole almeno due) |
| `ns-same-network` | `low` | Tutti i nameserver nella stessa /24 (o /48 IPv6) |
| `wildcard` | `info` | La zona ha un record wildcard. In evidence il nome provato e le risposte |
| `dnssec` | `low` | DNSSEC non attivo: né DS presso il padre né DNSKEY |
| `dnssec-ds` | `high` | DS presso il padre senza DNSKEY nella zona, o DS che non corrisponde a nessuna DNSKEY: la zona è bogus |
| `dnssec-ds` | `low` | Zona firmata ma DS assente presso il padre |
| `dnssec-signature` | `high` | Firme RRSIG del DNSKEY o del SOA scadute, non ancora valide, mancanti o non verificabili con le chiavi della zona |
| `dnssec-signature` | `medium` | Firme che scadono entro `rrsig_warn_hours` |

I conteggi e le date cambiano da un run all'altro e stanno in evidence, non
nel titolo: il finding diventa "cambiato" solo quando cambia la gravità.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Igiene DNS di un dominio

```json
{"domain": "example.com"}
```

Tutti i controlli, con il resolver di sistema. La tabella ha una riga per
controllo e per nameserver, compresi quelli superati.
[markdown-report](markdown-report.md) riassume i finding e `notify` consegna
il report.

```
dns-audit ──findings──▶ markdown-report ──report──▶ notify
```

### Sorveglianza delle firme DNSSEC

```json
{"domain": "example.com", "checks": ["dnssec", "delegation"], "rrsig_warn_hours": 72}
```

Solo DNSSEC e delega, con l'avviso tre giorni prima che le firme scadano:
serve quando la firma è affidata a un processo che può fermarsi senza che
nessuno se ne accorga. `notify` riceve i finding direttamente sulla porta
`findings`, con `min_severity` a piacere.

```
dns-audit ──findings──▶ notify
```

### Zone interne su un resolver dedicato

```json
{"domain_path": "domain", "resolver": "10.0.0.53:53", "query_timeout_ms": 5000, "max_nameservers": 4}
```

Un nodo [csv](../PLUGINS.md) con colonna `domain` manda le zone una alla
volta; le query di servizio vanno al resolver interno. `collect` raccoglie i
risultati per un report unico.

```
csv (colonna domain) ──out──▶ dns-audit ──findings──▶ collect ──▶ markdown-report
```

## Limiti

- Il dominio deve essere l'apice di una zona: un nome senza record NS propri
  (es. `www.example.com`) dà un quadro incompleto, non un finding.
- La prova AXFR è senza TSIG: un trasferimento autorizzato con TSIG non viene
  e non può essere verificato. IXFR non viene provato.
- La rete comune si valuta per /24 e /48: due reti diverse dello stesso
  operatore (stesso ASN) non vengono riconosciute. Per l'ASN usare
  [asn-lookup](asn-lookup.md) sugli indirizzi in `result.nameservers`.
- Un nameserver che non risponde viene segnalato come `lame/<ns>` solo se
  almeno un altro nameserver ha risposto: se non risponde nessuno, è più
  probabile un problema di rete del plugin e il quadro è incompleto.
- DNSSEC: si verificano solo le firme del DNSKEY e del SOA, non di ogni RRset
  della zona; NSEC/NSEC3 (negazione autenticata) non vengono verificati. Un
  algoritmo che la libreria non sa verificare non dà finding. La catena
  sopra il padre non viene verificata: il DS si prende dal resolver.
- Il wildcard si cerca con un solo nome, per A, AAAA e CNAME: un wildcard
  solo TXT o MX non viene visto.
- I nameserver vengono interrogati sulla porta 53 e senza ricorsione: un
  nameserver dietro un anycast diverso dal punto di vista del plugin può
  rispondere in modo diverso altrove.
- I nomi internazionalizzati vanno passati già in punycode (`xn--...`).

## Sicurezza

- Fa solo query DNS: nessun tentativo di login, nessuna scrittura (niente
  UPDATE dinamici né NOTIFY). La prova di ricorsione chiede un solo nome:
  per default di una zona riservata alla documentazione (RFC 2606).
- Le connessioni ai nameserver (UDP e TCP, AXFR compreso) e al resolver
  indicato in configurazione passano da `netguard`: metadata cloud e
  link-local sono sempre rifiutati, le reti private con
  `NETGUARD_BLOCK_PRIVATE=1`. Il resolver di sistema no: lo sceglie
  l'operatore.
- Di una zona trasferita non si conserva nulla oltre al numero di record e a
  cinque nomi d'esempio; nessun record finisce nei log.
- Un trasferimento si ferma a `axfr_max_records` record e al timeout: una
  zona enorme o un server lento non tengono occupato il plugin.

## Plugin collegati

- [dns-mail](dns-mail.md): i record della posta dello stesso dominio.
- [rdap-domain](rdap-domain.md): registrazione e DNSSEC dichiarato dal
  registro.
- [subdomain-enum](subdomain-enum.md): i sottodomini noti, utili se la zona
  ha un wildcard o un AXFR aperto.
- [change-watch](change-watch.md): allarme quando i record NS di un dominio
  cambiano.
