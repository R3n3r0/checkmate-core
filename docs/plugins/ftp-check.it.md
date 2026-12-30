# ftp-check

Categoria `scan`, binario `ftp-check` (`plugins/ftpcheck`), runtime
subprocess. Non richiede comandi di sistema: il protocollo FTP è implementato
nel plugin, basta un rootfs base.

Controllo di un server FTP: banner, login anonimo e supporto di `AUTH TLS`
(FTPS esplicito, RFC 4217). Serve a sapere se un server FTP lascia entrare
chiunque senza credenziali e se password e file viaggiano in chiaro.

Se il login anonimo riesce, il plugin fa solo `PWD` e un `LIST` della cartella
iniziale, letto per al massimo 50 voci. Non scarica nulla, non scrive nulla e
non cambia cartella. `RETR`, `STOR`, `DELE`, `MKD`, `CWD`, `PORT` e simili non
vengono mai mandati.

## Cosa controlla

- Banner, anche su più righe (`220-` … `220 `). Un `120` ("pronto fra n
  minuti") è seguito dal saluto vero.
- `FEAT`: le funzionalità dichiarate. Se elencano `AUTH TLS` (o `AUTH SSL`),
  il supporto è confermato.
- Login anonimo: `USER anonymous`, poi `PASS` con l'indirizzo configurato.
  230 (o 202) vuol dire accesso riuscito; 530, 332 e gli altri 5xx vogliono
  dire rifiuto.
- Con l'accesso riuscito: `PWD`, poi `EPSV` (o `PASV`) e `LIST`.
- Se `FEAT` non dice nulla su `AUTH TLS`, il plugin lo chiede su una
  connessione dedicata e la chiude subito dopo la risposta: dopo un `234` il
  server aspetta l'handshake, e la sessione non è più utilizzabile. L'handshake
  non viene fatto.

La connessione dati va **all'indirizzo della connessione di controllo**.
L'indirizzo dichiarato nella risposta `PASV` si ignora e se ne usa solo la
porta. Un server ostile non può quindi dirottare la connessione verso un altro
host (FTP bounce).

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `host` | stringa | — | IP o hostname. Vuoto = preso dalla porta `host` |
| `host_path` | stringa | — | Campo da cui leggere l'host se in ingresso arriva un oggetto |
| `port` | intero | 21 | 1–65535 |
| `timeout_ms` | intero | 15000 | Massimo 120000. Copre l'intero controllo, tutte le connessioni comprese |
| `anonymous_password` | stringa | `checkmate@example.com` | Indirizzo mandato con `PASS`. Validato come indirizzo di posta (`nome@dominio`, senza spazi né a capo) |
| `skip_list` | booleano | false | Con il login riuscito non fa `PWD` e `LIST` |

Campi sconosciuti e valori fuori scala vengono rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `host` | `any` | Host da verificare (stringa o oggetto, vedi `host_path`) |
| uscita `result` | `ftpresult` | `host`, `port`, `banner`, `banner_code`, `features`, `auth_tls` (`yes`/`no`/`unknown`), `auth_tls_source` (`feat`/`auth`), `anonymous` (`yes`/`no`/`unknown`), `user_code`, `pass_code`, `pwd`, `entries` (al massimo 50 righe di `LIST`), `entries_truncated`, `list_error`, `complete`, `note` |
| uscita `findings` | `findings` | Finding `ftp`, vedi sotto. Assente se il controllo non è arrivato in fondo |

La UI mostra una tabella `check`, `value`, `severity`.

## Finding

Asset: l'host. `port` e `protocol` = `tcp`.

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `ftp` | `banner` | `info` | Sempre. Il banner sta in titolo ed evidence: confrontarlo con le CVE note |
| `ftp` | `anonymous-login` | `high` | `USER anonymous` / `PASS` accettati. L'evidence riporta i codici e la cartella, non l'elenco dei file, che cambia da un run all'altro |
| `ftp` | `cleartext-only` | `medium` | `AUTH TLS` non supportato (5xx): credenziali e file viaggiano in chiaro |

L'uscita `findings` **non** viene emessa se il banner non è 220 (es. `421`
troppi utenti), o se l'esito del login anonimo o di `AUTH TLS` è incerto
(risposte 4xx, connessione caduta): una lista parziale chiuderebbe finding
forse ancora veri. Con l'host irraggiungibile il nodo fallisce con un errore.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Login anonimo su un server FTP

```json
{"host": "ftp.example.com"}
```

Controllo periodico sulla porta 21 con i valori di default. Se il server
accetta `anonymous` il finding è `high` e `result` riporta la cartella
iniziale e fino a 50 voci; senza `AUTH TLS` arriva anche `cleartext-only`
(`medium`). [finding-filter](finding-filter.md) lascia passare solo ciò che
merita un avviso, `notify` lo consegna.

```
ftp-check ──findings──▶ finding-filter ──kept──▶ notify
```

### FTP su porta alternativa, senza elencare i file

```json
{"host": "192.0.2.40", "port": 2121, "skip_list": true}
```

Per un server su una porta diversa dalla 21, quando non vuoi che il plugin
elenchi la cartella nemmeno se il login anonimo riesce: il finding
`anonymous-login` arriva lo stesso, senza nomi di file nel risultato.
[risk-score](risk-score.md) ordina i finding e
[remediation-advisor](remediation-advisor.md) propone come chiudere
l'accesso anonimo.

```
ftp-check ──findings──▶ risk-score ──prioritized──▶ remediation-advisor
```

### Server FTP di un elenco

```json
{"host_path": "host", "timeout_ms": 10000, "anonymous_password": "security@example.com"}
```

Un nodo [csv](../PLUGINS.md) con colonna `host` itera riga per riga, quindi
`ftp-check` gira una volta per server. `anonymous_password` è l'indirizzo che
compare nei log del server: con un indirizzo del tuo team chi gestisce il
server riconosce la scansione. `collect` raccoglie i risultati e
[markdown-report](markdown-report.md) ne fa un report unico.

```
csv (host) ──out──▶ ftp-check ──findings──▶ collect ──▶ markdown-report
```

## Limiti

- Solo FTP con `AUTH TLS` esplicito: l'FTPS implicito (990) non è gestito.
  Per quella porta usare [tls-check](tls-check.md).
- Il supporto di `AUTH TLS` si deduce da `FEAT` o dal `234`. Il plugin non
  verifica che l'handshake riesca, né che il server *imponga* TLS prima del
  login.
- Nessun test di scrittura. Un accesso anonimo che permette l'upload è più
  grave di quanto dica il finding: va verificato a mano.
- Al massimo 50 voci di `LIST`, 64 KiB di dati, 200 righe per risposta, 2048
  byte per riga. L'attesa del `226` dopo il `LIST` è limitata a 3 secondi.

## Sicurezza

- Solo comandi di lettura: `FEAT`, `USER`/`PASS` anonimi, `PWD`, `EPSV`/`PASV`,
  `LIST`, `AUTH TLS`, `QUIT`. Mai download, upload, cancellazioni o cambi di
  cartella.
- La connessione dati va sempre all'indirizzo del server di controllo: niente
  FTP bounce verso altri host.
- I comandi con CR o LF vengono rifiutati: la password anonima non può
  aggiungere comandi.
- Ogni connessione, anche quella dati, passa da `netguard`: metadata cloud e
  link-local sono sempre bloccati, le reti private con
  `NETGUARD_BLOCK_PRIVATE=1` (da elencare in `PLUGIN_ENV_ALLOW`). Nessun'altra
  variabile d'ambiente.

## Plugin collegati

- [port-scan](port-scan.md), [banner-grab](banner-grab.md): per trovare i
  server FTP e leggere il banner insieme agli altri servizi.
- [cve-lookup](cve-lookup.md): per confrontare la versione del server con le
  CVE note.
- [risk-score](risk-score.md), [finding-filter](finding-filter.md),
  [remediation-advisor](remediation-advisor.md): per ordinare, filtrare e
  correggere i finding.
