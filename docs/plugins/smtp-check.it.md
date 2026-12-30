# smtp-check

Categoria `scan`, binario `smtp-check` (`plugins/smtpcheck`), runtime
subprocess. Non richiede comandi di sistema: il dialogo SMTP e STARTTLS sono
nel plugin, basta un rootfs base.

Controllo di un server di posta SMTP **senza inviare posta**. Il plugin legge
il banner, chiede le estensioni con `EHLO`, prova `VRFY` con un nome innocuo,
esegue `STARTTLS` se offerto e, solo se richiesto, fa un test di open relay.
`DATA` non viene mai mandato: nessun messaggio può partire.

## Cosa controlla

- Banner e software riconoscibile (Postfix, Exim, Sendmail, Exchange,
  OpenSMTPD, qmail, Haraka, MDaemon), con la versione quando il banner la
  dichiara.
- Estensioni `EHLO`: `STARTTLS`, meccanismi `AUTH` (anche nella forma storica
  `AUTH=`), `SIZE`, `VRFY` ed `EXPN` annunciati. Se `EHLO` è rifiutato si
  ripiega su `HELO`, senza estensioni.
- `VRFY postmaster`: `postmaster` esiste per RFC 5321 su ogni server di posta,
  quindi chiederlo non rivela nulla. 250/251 vuol dire che `VRFY` conferma gli
  account; 252 e i 5xx no.
- `STARTTLS`: versione TLS, cipher, soggetto, emittente e scadenza del
  certificato, poi di nuovo `EHLO` per i meccanismi `AUTH` offerti sul canale
  cifrato. Il certificato non viene verificato: la verifica è compito di
  [tls-check](tls-check.md), che però non fa STARTTLS.
- `AUTH PLAIN` o `AUTH LOGIN` offerti **prima** di `STARTTLS`.
- Open relay, solo con `test_relay: true`: `MAIL FROM:<relay_from>`,
  `RCPT TO:<relay_to>`, poi sempre `RSET` e `QUIT`. Se `RCPT` è accettato il
  server fa da relay. Il test usa la sessione cifrata se c'è. Se l'handshake
  TLS fallisce, il test si ripete su una seconda connessione in chiaro.

Sequenza dei comandi: `EHLO`, `VRFY postmaster`, `STARTTLS`, `EHLO`,
[`MAIL FROM`, `RCPT TO`, `RSET`], `QUIT`.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `host` | stringa | — | IP o hostname. Vuoto = preso dalla porta `host` |
| `host_path` | stringa | — | Campo da cui leggere l'host se in ingresso arriva un oggetto |
| `port` | intero | 25 | 1–65535. Per la submission, 587 |
| `helo_name` | stringa | `checkmate.invalid` | Hostname presentato con `EHLO`. Per il test di relay conviene un nome reale: alcuni server rifiutano `RCPT` da un HELO non risolvibile, e il test darebbe un falso negativo |
| `timeout_ms` | intero | 15000 | Massimo 120000. Copre l'intero dialogo, seconda connessione compresa |
| `test_relay` | booleano | false | Abilita il test di open relay |
| `relay_from` | stringa | — | Mittente del test. Obbligatorio con `test_relay` |
| `relay_to` | stringa | — | Destinatario del test: un indirizzo **esterno** al server, che controlli. Obbligatorio con `test_relay` |

Gli indirizzi sono validati (`nome@dominio`, senza spazi, `<`, `>`, CR, LF).
Campi sconosciuti e valori fuori scala vengono rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `host` | `any` | Host da verificare (stringa o oggetto, vedi `host_path`) |
| uscita `result` | `smtpresult` | `host`, `port`, `banner`, `banner_code`, `software`, `esmtp`, `extensions`, `starttls`, `auth_mechanisms`, `size`, `vrfy_advertised`, `expn_advertised`, `vrfy` (`code`, `text`, `enabled`), `tls` (`ok`, `version`, `cipher`, `cert_not_after`, `cert_days_left`, `cert_subject`, `cert_issuer`, `auth_mechanisms` o `error`), `relay` (`tested`, `open`, `over_tls`, `mail_from_code`, `rcpt_to_code`, `reason`), `complete`, `note` |
| uscita `findings` | `findings` | Finding `smtp`, vedi sotto. Assente se il controllo non è arrivato in fondo |

La UI mostra una tabella `check`, `value`, `severity`.

## Finding

Asset: l'host. `port` e `protocol` = `tcp`.

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `smtp` | `banner` | `info` | Sempre. Banner e software stanno in titolo ed evidence |
| `smtp` | `starttls-missing` | `medium` | `STARTTLS` non annunciato, rifiutato, o con un handshake che fallisce |
| `smtp` | `auth-cleartext` | `high` | `AUTH PLAIN` o `LOGIN` offerti prima di `STARTTLS`: le password viaggiano in chiaro |
| `smtp` | `vrfy-enabled` | `low` | `VRFY postmaster` risponde 250 o 251: il server conferma l'esistenza degli account. L'evidence dice anche se `EXPN` è annunciato |
| `smtp` | `open-relay` | `critical` | `RCPT TO` verso `relay_to` accettato (250/251). L'evidence riporta i codici e il dominio del destinatario |

L'uscita `findings` **non** viene emessa se:

- il banner non è 220 (es. `554` per un IP in blacklist);
- `EHLO` e `HELO` sono entrambi rifiutati;
- `test_relay` è attivo ma il test non si è concluso. Una risposta 4xx
  (greylisting) a `MAIL` o `RCPT` non permette di dire nulla.

In questi casi i finding aperti restano aperti. Con l'host irraggiungibile il
nodo fallisce con un errore.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Server di posta in ingresso, senza test di relay

```json
{"host": "mail.example.com"}
```

Controllo periodico di un MX sulla porta 25: banner, `STARTTLS` con versione
TLS e giorni alla scadenza del certificato, `AUTH` in chiaro e `VRFY`.
Nessun `MAIL` o `RCPT` viene mandato. [finding-filter](finding-filter.md)
lascia passare solo ciò che merita un avviso, `notify` lo consegna.

```
smtp-check ──findings──▶ finding-filter ──kept──▶ notify
```

### Porta submission 587 dei client di posta

```json
{"host": "smtp.example.com", "port": 587, "helo_name": "scanner.example.com"}
```

Sulla porta usata dai client per spedire contano soprattutto `STARTTLS` e i
meccanismi `AUTH`: se `PLAIN` o `LOGIN` sono offerti prima della cifratura
il finding `auth-cleartext` è `high`. [risk-score](risk-score.md) ordina i
finding, [markdown-report](markdown-report.md) li riassume.

```
smtp-check ──findings──▶ risk-score ──▶ markdown-report
```

### Test di open relay verso una casella esterna

```json
{"host": "198.51.100.25", "helo_name": "scanner.example.org", "test_relay": true,
 "relay_from": "relay-test@example.com", "relay_to": "relay-check@example.org"}
```

Manda `MAIL FROM` e `RCPT TO` verso `relay_to`, poi `RSET`: se il
destinatario esterno è accettato il finding `open-relay` è `critical`. Il
messaggio non parte mai, perché `DATA` non viene mandato. `relay_to` deve
essere una casella **esterna** al server sotto test e controllata da te;
`helo_name` è un nome reale per non farsi rifiutare il `RCPT` e ottenere un
falso negativo. Con un greylisting (4xx) l'uscita `findings` resta muta.

```
smtp-check ──findings──▶ markdown-report ──report──▶ notify
```

### Tutti gli MX di un dominio

```json
{"host_path": "host"}
```

[dns-mail](dns-mail.md) trova i record MX del dominio e li mette in
`result.mx`, una lista di `{host, pref}`. `split` con `path: mx` li manda uno
alla volta, e `smtp-check` legge il nome dal campo `host` di ciascuno.
`collect` raccoglie i finding di tutti i server di posta e
[markdown-report](markdown-report.md) ne fa un report unico.

```
dns-mail ──result──▶ split (path: mx) ──out──▶ smtp-check ──findings──▶ collect ──▶ markdown-report
```

## Limiti

- Solo SMTP con `STARTTLS` esplicito. Il TLS implicito (465, SMTPS) non è
  gestito: per quella porta usare [tls-check](tls-check.md).
- Un server che offre `AUTH` solo agli indirizzi fidati, o che decide il relay
  in base all'indirizzo sorgente, viene visto dal punto di vista dello
  scanner, non di un client esterno.
- Il test di relay dice che `RCPT` è stato accettato. Alcuni server accettano
  tutto e rifiutano dopo `DATA`, che il plugin non manda mai: in quel caso il
  finding è un falso positivo, da verificare a mano.
- Al massimo 100 righe per risposta, 2048 byte per riga, 50 estensioni.

## Sicurezza

- Nessun messaggio può partire: `DATA` non viene mai mandato, e dopo il test
  di relay seguono sempre `RSET` e `QUIT`.
- `VRFY` chiede solo `postmaster`, che esiste per standard: non si
  enumerano account.
- Indirizzi e `helo_name` sono validati, e i comandi con CR o LF rifiutati:
  la configurazione non può iniettare comandi SMTP.
- La connessione passa da `netguard`: metadata cloud e link-local sono
  sempre bloccati, le reti private con `NETGUARD_BLOCK_PRIVATE=1` (da
  elencare in `PLUGIN_ENV_ALLOW`). Nessun'altra variabile d'ambiente.

## Plugin collegati

- [dns-mail](dns-mail.md): MX, SPF, DMARC e MTA-STS del dominio, e da dove
  prendere i server da controllare.
- [tls-check](tls-check.md): per SMTPS sulla 465 e per verificare la catena
  del certificato.
- [dnsbl-check](dnsbl-check.md): se l'IP del server è in una blacklist (un
  banner `554` spesso lo dice).
- [risk-score](risk-score.md), [finding-filter](finding-filter.md),
  [remediation-advisor](remediation-advisor.md): per ordinare, filtrare e
  correggere i finding.
