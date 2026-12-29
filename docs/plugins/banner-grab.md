# banner-grab

Categoria `scan`, binario `banner-grab` (`plugins/bannergrab`), runtime
subprocess. Non richiede comandi di sistema: basta un rootfs base.

## Cosa fa

Si collega alle porte TCP di un host e legge il banner che il servizio manda
da sé. Dal banner ricava servizio, prodotto e versione.

Il plugin non manda nulla, con un'eccezione: sulle porte di tipo HTTP, se il
servizio non parla entro `wait_ms`, manda una sola richiesta innocua,
`HEAD / HTTP/1.0`, e legge la risposta.

L'uscita `services` ha i campi che [cve-lookup](cve-lookup.md) legge (`host`,
`port`, `protocol`, `product`, `version`). Così la catena port-scan →
banner-grab → cve-lookup funziona senza nmap.

## Da dove arrivano le porte

Sulla porta d'ingresso `target`:

| Dato | Uso |
|---|---|
| `result` di `port-scan` | `host` e `open` |
| `result` di `nmap-scan` | `host` e `services` (`port`, `protocol`, `state`, `service`). Le righe non `tcp` o non `open` si saltano. Un servizio `http` senza `tunnel` attiva la sonda HTTP su quella porta |
| `open_ports` di `port-scan`, o una lista di numeri | Le porte. L'host viene dalla configurazione |
| Una stringa | L'host. Le porte vengono dalla configurazione |

`ports` in configurazione, se indicato, sostituisce le porte del nodo a monte.
`host` in configurazione vince su quello del dato. `host_path` legge l'host da
un altro campo dell'oggetto in ingresso.

## Riconoscimento

| Servizio | Come | Prodotto (nome di nmap) |
|---|---|---|
| `ssh` | `SSH-x.y-software` | `OpenSSH`, `Dropbear sshd`, altrimenti il nome del software |
| `smtp` | `220` con `SMTP`/`MAIL`, o porte 25/465/587 | `Exim smtpd`, `Postfix smtpd`, `Sendmail`, `Microsoft Exchange smtpd`, `OpenSMTPD` |
| `ftp` | `220` con `FTP`, o porta 21 | `vsftpd`, `ProFTPD`, `Pure-FTPd`, `FileZilla ftpd`, `Microsoft ftpd` |
| `pop3` | `+OK` | `Dovecot pop3d` |
| `imap` | `* OK` | `Dovecot imapd`, `Cyrus imapd`, `Courier Imapd` |
| `mysql` | Pacchetto di handshake (protocollo 10) o d'errore | `MySQL`, `MariaDB` (la versione toglie il prefisso `5.5.5-`) |
| `redis` | `-DENIED Redis…`, `-NOAUTH` | `Redis key-value store` |
| `http` | `HTTP/x.y nnn`, prodotto dall'header `Server` | `nginx`, `Apache httpd`, `Microsoft IIS httpd`, `lighttpd`, `Jetty`, altrimenti il nome dell'header |

I nomi di prodotto sono quelli di nmap: sono quelli che cve-lookup sa tradurre
in CPE (la sua tabella `prodottiNoti`). Un prodotto che cve-lookup non
conosce finisce fra i suoi `skipped`.

Un banner non riconosciuto viene riportato comunque, con `service` vuoto.

## Configurazione

| Campo | Tipo | Default | Note |
|---|---|---|---|
| `host` | stringa | — | IP o hostname. Vuoto = preso dal nodo a monte |
| `host_path` | stringa | — | Campo da cui leggere l'host |
| `ports` | lista di interi | — | Al massimo 100. Vuoto = dal nodo a monte |
| `http_ports` | lista di interi | 80, 81, 591, 2080, 3000, 5000, 5601, 7001, 8000, 8008, 8080, 8081, 8088, 8180, 8888, 9000, 9090, 9200 | Porte su cui mandare `HEAD /` se il servizio tace. Al massimo 100 |
| `timeout_ms` | intero | 3000 | Timeout di connessione per porta, massimo 10000 |
| `wait_ms` | intero | 2000 | Attesa del banner (e della risposta a `HEAD`), massimo 5000. Dopo i primi byte si aspettano altri 300 ms per i banner su più segmenti |
| `concurrency` | intero | 8 | Porte interrogate insieme, massimo 32 |

Il caso peggiore (giri × (`timeout_ms` + 2 × `wait_ms`)) deve stare sotto i
115 secondi, altrimenti la configurazione è rifiutata.

## Uscite

| Porta | Contenuto |
|---|---|
| `result` | `host`, `scanned`, `ports` (una riga per porta: `port`, `state` = `open`/`closed`/`filtered`, `service`, `product`, `version`, `banner`, `probe`), `services` |
| `services` | Una riga per porta con banner: `host`, `port`, `protocol` (`tcp`), `state`, `service`, `product`, `version`, `banner` |
| `findings` | Vedi sotto |

La UI mostra la tabella delle porte. I banner sono ripuliti dai caratteri di
controllo, con le righe unite da ` | `, e troncati a 512 caratteri.

## Finding

| Kind | Key | Gravità | Quando |
|---|---|---|---|
| `service-banner` | `tcp/<porta>` | info | La porta ha mandato un banner. Titolo: servizio, prodotto e versione. Evidence: `banner`, `service`, `product`, `version`, `probe` |

`asset` = l'host, `port` = la porta, `protocol` = `tcp`. La Key è la stessa
forma di `open-port`: resta stabile se il riconoscimento migliora o la
versione cambia, che rendono il finding "cambiato".

L'uscita `findings` è emessa se almeno una porta ha accettato la connessione,
o se tutte l'hanno rifiutata (l'host risponde). Se tutte sono andate in
timeout l'host era probabilmente irraggiungibile: niente `findings`, e quelli
aperti restano aperti.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Banner delle porte trovate da port-scan

```json
{"concurrency": 16}
```

Host e porte arrivano dal `result` di [port-scan](port-scan.md): si
interrogano solo le porte aperte, 16 alla volta. L'uscita `services` va a
[cve-lookup](cve-lookup.md); [finding-filter](finding-filter.md) lascia
notificare solo le CVE che contano.

```
port-scan ──result──▶ banner-grab ──services──▶ cve-lookup ──findings──▶ finding-filter ──kept──▶ notify
```

Va bene anche il `result` di [nmap-scan](nmap-scan.md): banner-grab ne legge
`services` e manda `HEAD /` sulle porte che nmap ha riconosciuto come `http`.

### Servizi di posta e database di un host

```json
{"host": "192.0.2.30", "ports": [21, 22, 25, 110, 143, 3306, 6379]}
```

Senza scansione a monte: host e porte sono in configurazione. Ogni banner
diventa un finding `service-banner`, che risulta "cambiato" quando il server
dichiara una versione diversa. [markdown-report](markdown-report.md) ne fa
un report.

```
banner-grab ──findings──▶ markdown-report
```

### Server web su una porta fuori elenco

```json
{"host": "198.51.100.12", "ports": [22, 10080], "http_ports": [10080], "wait_ms": 1000}
```

La 10080 non è fra le porte HTTP predefinite: elencandola in `http_ports`, se
il servizio tace per un secondo parte una sola richiesta `HEAD /` e il
prodotto si legge dall'header `Server`. Attenzione: `http_ports` sostituisce
l'elenco predefinito, non lo estende.

```
banner-grab ──services──▶ cve-lookup ──findings──▶ markdown-report
```

## Limiti

- Solo TCP in chiaro. Sulle porte TLS (443, 8443, 993, 995…) non si fa
  l'handshake: un servizio che aspetta il client non manda nulla e risulta
  `open` senza banner. Per TLS usare [tls-check](tls-check.md).
- La sonda HTTP parte solo sulle porte HTTP. Un server web su una porta fuori
  elenco va aggiunto a `http_ports`, oppure deve arrivare da nmap-scan come
  servizio `http`.
- Redis risponde a una connessione solo in protected mode. Altrimenti tace, e
  nessuna sonda viene mandata.
- Il riconoscimento è per firme: un banner modificato o generico dà
  `service` o `product` vuoti. Le versioni sono quelle dichiarate, senza i
  backport delle distribuzioni.
- Al massimo 100 porte, 4096 byte letti per porta, 1000 righe in ingresso.

## Sicurezza

- Sulle porte non HTTP non manda nulla: legge soltanto. Sulle porte HTTP
  manda al massimo una `HEAD / HTTP/1.0` con `User-Agent:
  checkmate-banner-grab`, che non modifica nulla sul server.
- Ogni connessione passa da `netguard`: metadata cloud e link-local sono
  sempre bloccati, le reti private con `NETGUARD_BLOCK_PRIVATE=1`. Una porta
  bloccata fa fallire il nodo con il motivo, invece di risultare chiusa.
- L'host è validato (solo hostname e IP); i banner sono ripuliti dai
  caratteri di controllo e troncati prima di finire in tabella e nei finding.
- Durata massima 2 minuti per esecuzione; una configurazione che nel caso
  peggiore la supererebbe è rifiutata subito.

## Variabili d'ambiente

Nessuna. `NETGUARD_BLOCK_PRIVATE` vale come per gli altri plugin di rete, e
va elencata in `PLUGIN_ENV_ALLOW`.

## Plugin collegati

- [port-scan](port-scan.md), [nmap-scan](nmap-scan.md): forniscono host e
  porte aperte.
- [cve-lookup](cve-lookup.md): CVE dei prodotti riconosciuti.
- [tls-check](tls-check.md): per i servizi TLS, che banner-grab non apre.
- [ssh-audit](ssh-audit.md), [smtp-check](smtp-check.md),
  [ftp-check](ftp-check.md): verifiche più approfondite dei singoli servizi.
