# dns-mail

Categoria `scan`, binario `dns-mail` (`plugins/dnsmail`), runtime subprocess.
Non richiede comandi di sistema: basta un rootfs base. Senza un `resolver` in
configurazione, nel rootfs serve `/etc/resolv.conf`.

## Cosa verifica

Interroga il DNS del dominio e controlla:

- **MX**: presenza. Un MX nullo (`.`, RFC 7505) vale come "il dominio non
  riceve posta" e non è un problema;
- **SPF**: esattamente un record `v=spf1`, terminato da `-all` o `~all`
  (oppure delegato con `redirect=`), e non più di 10 lookup DNS;
- **DMARC** su `_dmarc.<dominio>`: presenza, un solo record, policy `p`.
  Se il dominio non ha un record, si risale ai domini padre come nella
  ricerca ad albero di DMARCbis. Per un sottodominio vale la `sp` del padre,
  se presente, altrimenti la sua `p`;
- **CAA**: presenza, risalendo i domini padre come fanno le CA (RFC 8659);
- **MTA-STS**: il TXT `_mta-sts.<dominio>` con `v=STSv1`. Si verifica solo se
  il dominio riceve posta.

Le query vanno al resolver di sistema o a quello indicato in `resolver`. Il
resolver indicato è una destinazione scelta da chi scrive il workflow, quindi
la connessione (UDP e TCP) passa da `netguard`. Un resolver che netguard non
ammette viene rifiutato già in validazione.

`net.Resolver` non conosce i record CAA: la query CAA viene costruita a mano
(`golang.org/x/net/dns/dnsmessage`), in UDP con EDNS0, e ripetuta in TCP se
la risposta è troncata.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `domain` | stringa | — | Dominio. Accetta anche una URL (`https://www.example.com/`) o un indirizzo email (`info@example.com`), da cui si ricava il dominio. Vuoto = dal nodo a monte |
| `domain_path` | stringa | — | Campo da cui leggere il dominio se in ingresso arriva un oggetto |
| `resolver` | stringa | resolver di sistema | `ip:porta` o solo `ip` (porta 53), es. `192.0.2.53:53` o `[2001:db8::53]:53`. Gli hostname non sono ammessi |
| `timeout_ms` | intero | 10000 | Timeout dell'intera verifica, tutte le query comprese. Massimo 120000 |

Il dominio viene ridotto in minuscolo e senza punto finale. Deve avere almeno
due etichette e non può essere un indirizzo IP.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `domain` | `any` | Dominio da verificare (stringa o oggetto, vedi `domain_path`) |
| uscita `result` | `dnsmailresult` | Esito completo, emesso sempre |
| uscita `findings` | `findings` | Finding `dns-mail` |

`result` contiene questi campi:

- `domain`, `resolver`;
- `mx`, cioè la lista di `{host, pref}`;
- `spf` (i record trovati), `spf_all`, `spf_lookups`;
- `dmarc`, `dmarc_policy`, `dmarc_inherited_from`;
- `caa`, cioè la lista di `{flag, tag, value}`, e `caa_inherited_from`;
- `caa_error`, se la verifica CAA non è stata possibile;
- `mta_sts`;
- `complete`, `errors`, `findings`.

Un "record assente" (NXDOMAIN o risposta vuota) è un risultato. Un **errore**
del DNS (timeout, SERVFAIL, blocco di netguard) è un'altra cosa: il quadro è
incompleto, `complete` vale `false`, `errors` riporta i lookup falliti e
l'uscita `findings` non emette. Altrimenti un record che non è arrivato
sembrerebbe mancante, oppure l'host chiuderebbe finding ancora validi.

La UI è una tabella con le colonne `check`, `ok`, `severity`, `detail`.

## Finding

Kind sempre `dns-mail`, asset il dominio.

| Key | Severità | Significato |
|---|---|---|
| `mx` | `info` | Nessun MX: chi invia ripiega sul record A. Se il dominio non riceve posta, conviene un MX nullo |
| `spf` | `medium` | Nessun record SPF |
| `spf` | `medium` | Più record `v=spf1`: la valutazione dà permerror |
| `spf-all` | `high` | `+all` (o `all` senza qualificatore): qualunque server è autorizzato |
| `spf-all` | `medium` | `?all` (neutral) |
| `spf-all` | `medium` | Nessun `all` e nessun `redirect=` |
| `spf-lookups` | `medium` | Più di 10 lookup DNS (stima, vedi Limiti) |
| `dmarc` | `medium` | DMARC assente sul dominio e sui padri |
| `dmarc` | `medium` | Più record DMARC sullo stesso nome |
| `dmarc` | `medium` | `p=none`: solo monitoraggio |
| `dmarc` | `medium` | Tag `p` mancante o non valido |
| `dmarc` | `low` | `p=quarantine` o `p=reject` con `pct` sotto 100 |
| `caa` | `info` | Nessun record CAA sul dominio e sui padri |
| `mta-sts` | `info` | MTA-STS assente (o più record), su un dominio che riceve posta |

`spf-all` e `spf-lookups` si valutano solo se c'è esattamente un record SPF.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Protezione antispoofing di un dominio

```json
{"domain": "example.com"}
```

Controllo periodico di un dominio con il resolver di sistema. La tabella ha
una riga per controllo, compresi quelli superati.
[markdown-report](markdown-report.md) riassume i finding (SPF senza `-all`,
DMARC con `p=none`...) e `notify` consegna il report.

```
dns-mail ──findings──▶ markdown-report ──report──▶ notify
```

### Domini da un elenco di indirizzi email

```json
{"domain_path": "email", "resolver": "192.0.2.53:53"}
```

Un nodo [csv](../PLUGINS.md) con colonna `email` itera riga per riga:
`dns-mail` ricava il dominio dall'indirizzo e interroga il resolver indicato
invece di quello di sistema. `collect` raccoglie i risultati per un report
unico. Come flow completo:

```json
{
  "name": "posta dei domini",
  "nodes": [
    {"key": "elenco", "name": "Contatti", "plugin_id": "csv@subprocess",
     "config": {"text": "email\ninfo@example.com\nsupporto@example.org\n"}},
    {"key": "dns", "name": "DNS posta", "plugin_id": "dns-mail@subprocess",
     "config": {"domain_path": "email", "resolver": "192.0.2.53:53"}}
  ],
  "edges": [
    {"from_key": "elenco", "from_port": "out", "to_key": "dns", "to_port": "domain"}
  ]
}
```

```
csv (colonna email) ──out──▶ dns-mail ──findings──▶ collect ──▶ markdown-report
```

### Sottodominio che invia newsletter

```json
{"domain": "https://news.example.com/", "timeout_ms": 20000}
```

`domain` accetta anche una URL, da cui si prende il nome
(`news.example.com`). Se il sottodominio non ha un suo record DMARC vale
quello del padre, con la sua `sp` se presente: `result.dmarc_inherited_from`
dice da dove viene. Il timeout di 20 secondi lascia tempo a un SPF con molti
`include` da seguire.

```
dns-mail ──findings──▶ markdown-report
```

## Limiti

- **Il conteggio dei lookup SPF è approssimato.** `include`, `a`, `mx`, `ptr`,
  `exists` e `redirect` valgono uno ciascuno, e `include`/`redirect` vengono
  seguiti ricorsivamente. Però:
  - le macro (`%{...}`) non vengono espanse;
  - i lookup "vuoti" (RFC 7208, 4.6.4) e il limite di 10 nomi per `mx` e
    `ptr` non vengono contati;
  - un `include` che non risolve viene contato ma non seguito;
  - il conteggio si ferma oltre 20 query o 10 livelli.

  Le note sulle approssimazioni finiscono nell'evidenza del finding.
- DKIM non viene verificato: i selettori non si possono enumerare dal DNS.
- MTA-STS: si controlla solo il record TXT, non la policy su
  `https://mta-sts.<dominio>/.well-known/mta-sts.txt`. TLS-RPT non viene
  verificato.
- La ricerca DMARC sui padri si ferma al dominio di secondo livello: senza
  Public Suffix List, per suffissi come `co.uk` si interroga anche
  `_dmarc.co.uk`.
- CAA: senza `resolver` la query va al primo `nameserver` di
  `/etc/resolv.conf`. Dove il file non c'è (es. Windows) la verifica CAA viene
  saltata e il motivo finisce in `caa_error`. In quel caso non c'è un finding
  e il quadro resta completo.
- Con il resolver di sistema le query non passano da netguard: il resolver
  lo sceglie l'operatore, non chi scrive il workflow.
- DNSSEC non viene validato: il plugin si fida del resolver.
- I nomi internazionalizzati vanno passati già in punycode (`xn--...`).

## Sicurezza

- Fa solo query DNS attraverso il resolver: nessuna connessione ai server
  di posta o web del dominio, nemmeno per la policy MTA-STS.
- Un `resolver` indicato in configurazione è raggiunto attraverso
  `netguard`: metadata cloud e link-local sono sempre rifiutati, le reti
  private con `NETGUARD_BLOCK_PRIVATE=1`. Un resolver non ammesso è un errore
  di validazione.
- Gli errori su una URL non la riportano per intero: può contenere
  credenziali.

## Plugin collegati

- [smtp-check](smtp-check.md): il server di posta (STARTTLS, open relay).
- [dnsbl-check](dnsbl-check.md): se gli IP dei server di posta sono nelle
  blocklist.
- [rdap-domain](rdap-domain.md): registrazione, scadenza e DNSSEC dello
  stesso dominio.
- [tls-check](tls-check.md): il certificato dei servizi HTTPS del dominio.
