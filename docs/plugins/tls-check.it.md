# tls-check

Categoria `scan`, binario `tls-check` (`plugins/tlscheck`), runtime subprocess.
Non richiede comandi di sistema: basta un rootfs base.

## Cosa verifica

Si collega al servizio TLS indicato e controlla:

- il certificato: soggetto, emittente, SAN, scadenza e giorni rimasti;
- la catena, verificata contro le radici di sistema. Un errore non è fatale:
  diventa un finding;
- il nome: il certificato deve coprire lo SNI (o l'host, se non c'è SNI);
- chiavi deboli: RSA sotto 2048 bit, EC sotto 256 bit, DSA;
- firme deboli: SHA-1 e MD5 su foglia e intermedi. La radice autofirmata
  non conta;
- versione TLS e cipher suite negoziate;
- se il server accetta TLS 1.0 e TLS 1.1, con un handshake separato per
  ciascuna versione.

La connessione passa da `netguard`, quindi gli endpoint di metadata cloud e
il link-local sono bloccati. Con `NETGUARD_BLOCK_PRIVATE=1` sono bloccati
anche loopback e reti private.

Fa fino a tre handshake: quello principale (minimo TLS 1.0, suite di default
di Go) e le due sonde legacy. Su nessuna connessione viaggiano dati applicativi.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `host` | stringa | — | Hostname, IP, `host:porta` o URL (`https://host:8443/`). Vuoto = dal nodo a monte |
| `host_path` | stringa | — | Campo da cui leggere l'host se in ingresso arriva un oggetto |
| `port` | intero | 443 | Porta del servizio. Vince su quella della URL. 1-65535 |
| `sni` | stringa | l'host, se non è un IP | Nome presentato al server e verificato sul certificato |
| `timeout_ms` | intero | 10000 | Timeout di **ciascun** handshake. Massimo 120000 |
| `warn_days` | intero | 30 | Sotto questa soglia la scadenza diventa `medium`. 1-3650 |

I valori fuori scala vengono rifiutati, non ridotti. Gli errori non riportano
mai una URL con credenziali, path o query.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `host` | `any` | Host da verificare (stringa o oggetto, vedi `host_path`) |
| uscita `result` | `tlsresult` | Esito completo, emesso sempre |
| uscita `findings` | `findings` | Finding `tls-certificate` e `tls-protocol` |

`result` contiene `host`, `port`, `sni`, `reachable`, `error`, `tls_version`,
`cipher_suite`, `subject`, `issuer`, `sans`, `serial`, `fingerprint_sha256` e
`fingerprint_sha1` (impronte del certificato foglia, che
[cti-ioc-match](cti-ioc-match.md) confronta con gli indicatori x509), `not_before`,
`not_after`, `days_left`, `key_type`, `key_bits`, `signature_algorithm`,
`chain_valid`, `chain_error`, `hostname_valid`, `hostname_error`, `chain`
(al massimo 10 certificati), `tls10` e `tls11` (`{accepted, detail}`) e
`findings` (il numero di finding).

Se l'handshake principale fallisce (porta chiusa, servizio non TLS, blocco di
netguard) il nodo **non** fallisce. `result` riporta `reachable: false` e
`error`, e l'uscita `findings` non emette: senza un handshake non si è
verificato niente, e una lista vuota farebbe credere all'host che i finding
del run precedente siano risolti.

La UI è una tabella con le colonne `check`, `ok`, `severity`, `detail`, con
una riga per controllo, compresi quelli superati.

## Finding

Asset: l'host. Sulla porta 443 la chiave è il nome del controllo; sulle altre
porte porta anche il numero (`expiry:8443`), così due servizi TLS dello stesso
host restano distinti.

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `tls-certificate` | `expiry` | `high` | Certificato scaduto |
| `tls-certificate` | `expiry` | `medium` | Scade entro `warn_days` giorni |
| `tls-certificate` | `expiry` | `info` | Certificato valido. È emesso sempre, così un rinnovo risulta come finding modificato |
| `tls-certificate` | `chain` | `high` | La catena non si verifica: certificato autofirmato, CA sconosciuta, intermedio mancante o firma rifiutata. Non viene emesso se l'unico problema è la scadenza, già coperta da `expiry` |
| `tls-certificate` | `hostname` | `high` | Il certificato non copre lo SNI o l'host |
| `tls-certificate` | `hostname` | `low` | Servizio raggiunto per IP senza `sni`, e il certificato non copre l'IP |
| `tls-certificate` | `weak-key` | `high` | Chiave RSA < 2048, EC < 256 o DSA nella catena |
| `tls-certificate` | `weak-signature` | `medium` | Firma SHA-1 nella catena |
| `tls-certificate` | `weak-signature` | `high` | Firma MD5 o MD2 nella catena |
| `tls-protocol` | `tls1.0` | `medium` | Il server accetta TLS 1.0 |
| `tls-protocol` | `tls1.1` | `medium` | Il server accetta TLS 1.1 |

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Scadenza del certificato di un sito

```json
{"host": "example.com", "warn_days": 21}
```

Controllo periodico di un sito HTTPS. Sotto i 21 giorni il finding `expiry`
diventa `medium`, a certificato scaduto `high`. La tabella ha una riga per
controllo, compresi quelli superati.

```
tls-check ──findings──▶ markdown-report ──report──▶ notify
```

[markdown-report](markdown-report.md) riassume l'esito per gravità e
`notify` lo consegna a chi gestisce i rinnovi.

### Servizio TLS su porta non standard, raggiunto per IP

```json
{"host": "192.0.2.10", "port": 8443, "sni": "api.example.com", "timeout_ms": 5000}
```

Per un pannello o un'API esposti su una porta diversa dalla 443 e raggiunti
per indirizzo. Con `sni` il server riceve il nome giusto e il certificato
viene verificato su quel nome; senza, il controllo `hostname` scende a `low`
perché un certificato raramente copre l'IP.

```
tls-check ──findings──▶ risk-score ──▶ markdown-report
```

### Certificati di un elenco di siti

```json
{"host_path": "host", "warn_days": 30}
```

Un nodo [csv](../PLUGINS.md) con colonna `host` itera riga per riga, quindi
`tls-check` gira una volta per sito; `collect` raccoglie i risultati e
[markdown-report](markdown-report.md) ne fa un report unico.

```
csv (host) ──out──▶ tls-check ──findings──▶ collect ──▶ markdown-report
```

Come flow completo:

```json
{
  "name": "certificati",
  "nodes": [
    {"key": "elenco", "name": "Siti", "plugin_id": "csv@subprocess",
     "config": {"text": "host\nexample.com\nmail.example.com:8443\n"}},
    {"key": "tls", "name": "TLS", "plugin_id": "tls-check@subprocess",
     "config": {"host_path": "host", "warn_days": 30}}
  ],
  "edges": [
    {"from_key": "elenco", "from_port": "out", "to_key": "tls", "to_port": "host"}
  ]
}
```

## Limiti

- **Sonde TLS 1.0/1.1.** Il client `crypto/tls` di Go offre queste versioni
  solo se richieste esplicitamente (`MinVersion`), e solo con le suite che
  implementa. Le sonde le elencano tutte, comprese quelle insicure (RSA key
  exchange, 3DES, RC4). Un server che accetta TLS 1.0 solo con suite che Go
  non conosce (DHE, CAMELLIA, SEED…) risulta "non accettato". Sono quindi
  possibili falsi negativi, mai falsi positivi. SSLv3 non si può verificare.
  In modalità FIPS (`GODEBUG=fips140=only`) le sonde falliscono sempre.
- La catena si verifica contro le radici del sistema su cui gira il plugin:
  nel rootfs servono i certificati CA (`/etc/ssl/certs`). Senza, ogni catena
  risulta non valida.
- Non controlla la revoca (OCSP/CRL), il Certificate Transparency e le
  cipher suite deboli accettate: riporta solo quella negoziata.
- Non fa STARTTLS (SMTP, IMAP, LDAP…): il servizio deve parlare TLS dal primo
  byte.
- Analizza solo il primo indirizzo a cui la connessione riesce: con più
  indirizzi dietro un nome, gli altri server non vengono verificati.

## Sicurezza

- Fa solo handshake TLS: nessuna richiesta HTTP, nessun dato applicativo.
- La connessione passa da `netguard`: metadata cloud e link-local sono
  sempre bloccati, le reti private con `NETGUARD_BLOCK_PRIVATE=1`.
- Gli errori non riportano mai credenziali, path o query di una URL.

## Plugin collegati

- [http-headers](http-headers.md): gli header di sicurezza dello stesso sito.
- [http-exposure](http-exposure.md): file e pannelli esposti per errore.
- [smtp-check](smtp-check.md): per STARTTLS sui server di posta, che
  `tls-check` non fa.
- [risk-score](risk-score.md), [finding-filter](finding-filter.md):
  per ordinare i finding per rischio e togliere le eccezioni accettate
  prima di notificarli.
