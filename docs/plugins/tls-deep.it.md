# tls-deep

Categoria `scan`, binario `tls-deep` (`plugins/tlsdeep`), runtime subprocess.
Non richiede comandi di sistema: ClientHello, STARTTLS, JARM e revoca sono
implementati nel plugin. Basta un rootfs base.

Esamina a fondo la configurazione TLS di un servizio, **su tutti gli
indirizzi A/AAAA** del nome: le cipher suite accettate per ogni versione e
l'ordine del server, il JARM, la revoca del certificato e, se richiesto, il
certificato contro la SSL Blacklist di abuse.ch. Parla STARTTLS con SMTP,
IMAP, POP3, FTP, LDAP e PostgreSQL. Dove [tls-check](tls-check.md) guarda il
certificato e le versioni con un handshake di Go, tls-deep enumera quello che
il server accetta davvero, comprese le suite che Go non sa nemmeno offrire.

## Cosa fa

Per ogni porta di `ports` (default quella della URL, o 443) e ogni indirizzo
del nome (al massimo `max_addresses`, solo il primo con `all_addresses:
false`):

1. **Enumerazione delle suite.** Per ogni versione di `versions` (SSLv3,
   TLS 1.0, 1.1, 1.2, 1.3) il plugin scrive a mano un ClientHello che offre
   l'intero catalogo (circa 130 suite IANA per le versioni fino alla 1.2,
   comprese EXPORT, NULL, anon, RC4, DES, 3DES, IDEA, SEED, CAMELLIA, ARIA,
   CCM; le cinque di TLS 1.3 per la 1.3), legge la suite scelta nel
   ServerHello, la toglie e ripete finché il server rifiuta. **L'handshake
   non viene mai completato**: dopo il ServerHello (o l'alert) la
   connessione si chiude. Una versione è accettata solo se il ServerHello la
   conferma (`supported_versions` per TLS 1.3, HelloRetryRequest compresa).
2. **Ordine del server.** Con due o più suite, un ClientHello con l'ordine
   rovesciato dice se il server impone il proprio ordine (`server_order`).
3. **JARM** (`jarm`, default acceso, solo sulle porte a TLS implicito): i
   dieci ClientHello dell'impronta JARM di Salesforce e l'hash di 62
   caratteri. È una riscrittura in Go dell'implementazione di riferimento
   (`jarm.py`, BSD-3-Clause): stessi pacchetti, stesso parsing, stesso hash.
4. **Revoca** (`revocation`, default accesa), **CRL prima di tutto**: un
   handshake completo con crypto/tls legge la catena (senza verificarla) e
   l'eventuale risposta OCSP pinzata; la CRL indicata nel certificato
   (`http`/`https`, al massimo due punti di distribuzione) si scarica, se ne
   verifica la firma con il certificato dell'emittente inviato dal server, e
   si cerca il numero di serie. Solo se il certificato non indica una CRL si
   usa l'OCSP: prima quello pinzato, poi il responder dell'AIA. Le CRL
   valgono per l'esecuzione: più indirizzi con lo stesso certificato costano
   un download solo.
5. **SSLBL** (`sslbl`, default spento): lo SHA-1 del certificato contro la
   [SSL Blacklist](https://sslbl.abuse.ch/) di abuse.ch, i certificati usati
   dai server di comando e controllo dei malware. L'elenco si scarica una
   volta ogni 6 ore per processo; `sslbl_key_env` indica, se serve, la
   variabile con l'Auth-Key di abuse.ch.

**Il servizio di una porta** decide il dialogo prima del ClientHello:

| Porte | Servizio | Dialogo |
|---|---|---|
| 25, 587 | `smtp` | banner 220, `EHLO`, `STARTTLS` annunciato, `STARTTLS` → 220 |
| 143 | `imap` | `* OK`, `cm1 STARTTLS` → `cm1 OK` |
| 110 | `pop3` | `+OK`, `STLS` → `+OK` |
| 21 | `ftp` | 220, `AUTH TLS` → 234 |
| 389 | `ldap` | ExtendedRequest StartTLS (OID 1.3.6.1.4.1.1466.20037) → resultCode 0 |
| 5432 | `postgres` | SSLRequest → `S` |
| 465, 993, 995, 990, 636 | `smtps`, `imaps`, `pop3s`, `ftps`, `ldaps` | TLS implicito |
| tutte le altre | `tls` | TLS implicito |

`starttls` cambia il servizio di una porta (`{"2525": "smtp"}`). Ogni
handshake apre una connessione nuova e ripete il dialogo.

**Il tetto.** Ogni connessione conta come un handshake, per indirizzo e
porta: un server TLS 1.2 tipico costa una trentina di handshake per
l'enumerazione, più 10 per il JARM e uno per il certificato. Oltre
`max_handshakes` (default 150) l'enumerazione è **parziale** e il nodo non
emette `findings`. `delay_ms` mette una pausa fra due handshake, per i
servizi dietro un IDS che conta le connessioni.

Un ClientHello senza risposta entro `handshake_timeout_ms` vale come un
rifiuto (alcuni server tacciono sulle versioni che non conoscono) ed è
contato negli avvisi dell'indirizzo.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `host` | testo | — | Hostname, IP o URL (`https://host:porta`). Vuoto = dalla porta `host` |
| `host_path` | testo | — | Campo da cui leggere l'host se in ingresso arriva un oggetto |
| `ports` | lista di interi | 443 | Porte da esaminare (al massimo 10). Vuoto = quella della URL |
| `starttls` | oggetto | — | Servizio per porta: `tls`, `smtp`, `imap`, `pop3`, `ftp`, `ldap`, `postgres`, `smtps`, `imaps`, `pop3s`, `ftps`, `ldaps` |
| `sni` | testo | l'host | Nome presentato al server; vuoto e host IP = nessun SNI |
| `versions` | lista di testi | tutte | Fra `ssl3`, `tls1.0`, `tls1.1`, `tls1.2`, `tls1.3` |
| `all_addresses` | booleano | true | Tutti gli A/AAAA, non solo il primo |
| `max_addresses` | intero | 4 | Indirizzi per nome (1–16) |
| `max_handshakes` | intero | 150 | Per indirizzo e porta (20–400) |
| `delay_ms` | intero | 0 | Pausa fra due handshake (0–2000) |
| `jarm` | booleano | true | Calcola il JARM sulle porte a TLS implicito |
| `revocation` | booleano | true | Controlla la revoca del certificato |
| `sslbl` | booleano | false | Confronta il certificato con la SSLBL |
| `sslbl_key_env` | testo | — | Nome della variabile d'ambiente con l'Auth-Key di abuse.ch (da elencare in `PLUGIN_ENV_ALLOW`); solo con `sslbl` |
| `handshake_timeout_ms` | intero | 5000 | Per connessione, massimo 30000 |
| `timeout_ms` | intero | 300000 | Intera esecuzione, massimo 900000 |

Campi sconosciuti, porte o servizi sconosciuti, versioni sconosciute, tetti
fuori scala, SNI che non è un hostname e un valore al posto del nome della
variabile in `sslbl_key_env` sono rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `host` | `any` | Host da esaminare (stringa o oggetto, vedi `host_path`) |
| uscita `result` | `tlsdeepresult` | `host`, `sni`, `addresses`, `ports` (per porta `port`, `service`, `addresses`: per indirizzo `versions` con `accepted`, `suites` nell'ordine di scelta e `server_order`, `jarm`, `revocation`, `sha1`, `sslbl`, `handshakes`, `warnings`, `error`), `warnings`, `findings`, `error` o `incomplete` |
| uscita `jarm` | `any` | Le impronte: `host`, `address`, `port`, `jarm`, `id` (`jarm/<host>:<porta>/<ip>`). Assente se nessun JARM è stato calcolato |
| uscita `findings` | `findings` | Finding `tls-cipher`, `tls-protocol`, `tls-revocation`, `threat-intel` |

La UI è una tabella con le colonne `port`, `address`, `check`, `outcome`,
`severity`, `detail`.

**Quando l'uscita `findings` non c'è.** Se il nome non risolve, se una
connessione non si apre, se lo STARTTLS non è offerto o è rifiutato, se il
tetto di handshake è raggiunto, se il certificato non si legge, se la CRL o
l'OCSP non rispondono (con `revocation`), se la SSLBL non si scarica (con
`sslbl`), o se il tempo scade: un'enumerazione parziale farebbe risolvere
all'host i finding delle suite non riprovate. `result` dice perché.

## Finding

Asset: l'host come indicato (nome o IP). Porta e protocollo `tcp` nel
finding; `addresses` in evidence elenca gli indirizzi su cui vale. Un finding
è uno per porta anche se vale su più indirizzi: la gravità è la più alta.

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `tls-cipher` | `<porta>/<versione>/<suite>` | `high` | Suite NULL, anon, EXPORT o RC4 accettata |
| `tls-cipher` | `<porta>/<versione>/<suite>` | `medium` | Suite 3DES (SWEET32), DES, RC2 o IDEA |
| `tls-cipher` | `<porta>/<versione>/<suite>` | `low` | Scambio di chiavi senza forward secrecy (`TLS_RSA_*`, DH/ECDH statici), tag CCM_8, ChaCha20 di bozza |
| `tls-protocol` | `<servizio>/<porta>/ssl3` | `high` | SSLv3 accettato, su qualunque servizio |
| `tls-protocol` | `<servizio>/<porta>/tls1.0`, `…/tls1.1` | `medium` | TLS 1.0 o 1.1 su un servizio STARTTLS o a TLS implicito diverso da `tls` (posta, FTP, LDAP, PostgreSQL) |
| `tls-revocation` | `<porta>/revoked` | `high` | Certificato revocato. Evidence: `serial`, `issuer`, `method` (`crl`, `ocsp`, `ocsp-stapled`), `source`, `revoked_at`, `reason` |
| `tls-revocation` | `<porta>/no-revocation-info` | `low` | Il certificato non indica né CRL né OCSP (CA interne, autofirmati) |
| `tls-revocation` | `<porta>/ocsp-stapling` | `info` | Il certificato indica un responder OCSP ma il server non pinza la risposta |
| `threat-intel` | `sslbl/certificate` (`:<porta>` fuori dalla 443) | `high` | SHA-1 del certificato nella SSLBL. Evidence: `sha1`, `reason` |

Evidence di `tls-cipher`: `suite`, `id`, `version`, `service`, `weakness`
(`null`, `anon`, `export`, `rc4`, `3des`, `des`, `legacy-cipher`,
`no-forward-secrecy`, `short-tag`, `draft`), `preference` (posizione nella
scelta del server) e `server_order`. Le suite robuste restano nel risultato.

TLS 1.0 e 1.1 su un servizio `tls` (HTTPS e porte generiche) sono di
[tls-check](tls-check.md) (`tls-protocol` con Key `tls1.0`): tls-deep non li
riemette, per non avere lo stesso problema due volte con due Key. L'OCSP
assente non è una debolezza: dal 2025 Let's Encrypt non lo offre più.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Suite TLS dei server cloud per PCI DSS

```json
{"host_path": "host", "jarm": false, "delay_ms": 50}
```

[cloud-inventory](cloud-inventory.md) manda un asset pubblico per giro;
tls-deep ne legge l'host e ne enumera le suite su ogni indirizzo. Le suite
deboli diventano `tls-cipher`, che [compliance-map](compliance-map.md) riporta
a PCI DSS 4.2.1, e [defectdojo-push](defectdojo-push.md) le porta nel
programma di vulnerability management.

```
cloud-inventory ──asset──▶ tls-deep ──findings──▶ compliance-map ──▶ defectdojo-push
```

### Server di posta con STARTTLS

```json
{"host": "mail.example.com", "ports": [25, 587, 465, 143, 993, 110, 995], "revocation": true}
```

SMTP in ingresso e in invio, IMAP e POP3 con STARTTLS, più le porte a TLS
implicito. TLS 1.0 su un servizio di posta diventa `tls-protocol`
(`smtp/25/tls1.0`), una suite EXPORT un `tls-cipher` high.
[finding-filter](finding-filter.md) toglie gli `info` prima di
[notify](notify.md). Sono circa 7 × 40 handshake per indirizzo: con un IDS
davanti, aggiungere `delay_ms`.

### JARM e certificati dei C&C noti

```json
{"host": "www.example.com", "versions": ["tls1.2", "tls1.3"], "sslbl": true}
```

Solo le versioni moderne, il JARM di ogni indirizzo e il certificato contro
la SSLBL: un certificato di un C&C noto su un proprio host è un finding
`threat-intel` high. Nel [report](markdown-report.md) il JARM raggruppa gli
host con lo stesso stack TLS, e un JARM diverso da quello degli altri
indirizzi dello stesso nome rivela un server fuori standard.

### Servizio interno su porta non standard

```json
{"host": "10.0.0.15", "ports": [6432, 389], "starttls": {"6432": "postgres"}, "sni": "db.intranet.example", "delay_ms": 200, "max_handshakes": 200}
```

Un pgbouncer sulla 6432 e un LDAP sulla 389, raggiunti per IP con il nome da
presentare in `sni` e una pausa fra gli handshake. [risk-score](risk-score.md)
pesa i finding per host, il [report](markdown-report.md) li raccoglie.

## Limiti

- L'enumerazione si ferma alla prima suite che il server sceglie fuori da
  quelle offerte (succede con stack difettosi): il risultato lo dice
  (`(non offerta)`) e le suite successive non si vedono.
- SSLv2 non si prova. I gruppi offerti sono x25519, P-256/384/521 e
  ffdhe2048/3072: un server che accetta una suite ECDHE solo con altre curve
  la rifiuta. Le debolezze dei gruppi DH (Logjam con DH a 1024 bit) non si
  misurano.
- L'ordine del server si deduce da un solo ClientHello rovesciato: un server
  con preferenze per gruppi di suite (ChaCha20 solo per i client senza AES)
  può risultare "ordine del client".
- Il JARM riprende `jarm.py` anche nei suoi limiti: legge al più 1484 byte
  della risposta, e lo stesso server dietro bilanciatori diversi può dare
  JARM diversi.
- La revoca vale per il certificato foglia; una CRL firmata da una chiave
  delegata, o una catena in cui il server non manda l'emittente, si leggono
  senza verificarne la firma (`crl_signature_unchecked`) o, per l'OCSP, non
  si verificano affatto (esito incompleto).
- STARTTLS senza autenticazione SASL e senza XMPP, NNTP, RDP: per questi
  servizi il dialogo non c'è.

## Sicurezza

- Tutte le connessioni, le CRL, l'OCSP e la SSLBL passano da netguard; le
  richieste HTTP non seguono redirect verso altri host.
- Nessun dato applicativo: dopo il ServerHello la connessione si chiude, e
  l'unico handshake completo (per il certificato) non invia nulla. Il
  dialogo STARTTLS usa solo i comandi che portano al TLS.
- Il tetto per indirizzo, la pausa facoltativa e il timeout per connessione
  limitano il carico; le risposte sono trattate come ostili (record e
  ServerHello con tetto, righe STARTTLS ≤ 1024 byte, CRL ≤ 32 MiB, OCSP ≤
  64 KiB, SSLBL ≤ 16 MiB).
- L'Auth-Key di abuse.ch si legge da una variabile d'ambiente indicata per
  nome e va solo nell'header della richiesta alla SSLBL: mai in result,
  finding, log o errori. La URL della SSLBL si sostituisce solo con
  `TLSDEEP_SSLBL_URL`, che esiste per i test e non è nella config del nodo.

## Plugin collegati

- [tls-check](tls-check.md): certificato (scadenza, catena, nome, chiavi) e
  TLS 1.0/1.1 sulle porte HTTPS.
- [smtp-check](smtp-check.md), [ftp-check](ftp-check.md): STARTTLS assente o
  credenziali in chiaro.
- [threat-intel](threat-intel.md): le altre fonti di abuse.ch.
- [cloud-inventory](cloud-inventory.md), [compliance-map](compliance-map.md),
  [remediation-advisor](remediation-advisor.md).
