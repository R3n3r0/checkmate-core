# change-watch

Categoria `diff`, binario `change-watch` (`plugins/changewatch`), runtime
subprocess. Non richiede comandi di sistema: basta un rootfs base. Per gli
oggetti `dns` senza un `resolver` in configurazione, nel rootfs serve
`/etc/resolv.conf`; per le pagine `https` servono le radici di sistema.

## Cosa fa

Calcola un'impronta SHA-256 di oggetti che non dovrebbero cambiare senza
preavviso e la confronta con quelle attese:

- **`tls`**: il certificato foglia presentato da un servizio TLS
  (`fingerprint_of: certificate`, default) o solo la sua chiave pubblica
  (`public-key`, lo SPKI). La seconda resta uguale ai rinnovi che non
  cambiano chiave, la prima cambia a ogni rinnovo;
- **`dns`**: l'insieme dei record A, AAAA, CNAME, MX, NS e TXT (tutti, o
  quelli in `records`) di un nome, chiesti al resolver. L'impronta non
  dipende né dall'ordine delle risposte né dai TTL;
- **`http`**: lo status e il contenuto di una pagina (GET, al massimo
  `max_body_bytes`), dopo aver tolto le corrispondenze delle espressioni
  regolari in `ignore`: token CSRF, timestamp, nonce, contatori, tutto ciò
  che cambia a ogni richiesta senza che la pagina sia cambiata davvero.

### Dove sta lo stato

Un plugin non ricorda nulla fra un run e l'altro. change-watch lascia lo
stato in due posti, con due usi diversi.

**Le impronte attese (pin)** stanno in `expected`, per ogni oggetto, oppure
arrivano da un nodo a monte sulla porta `expected` (vale per gli oggetti che
non ne hanno in configurazione). Se l'impronta osservata non è fra quelle
attese, il plugin emette su `changed`, e **solo allora**, come fa
[baseline-diff](baseline-diff.md) con `drift`: un `alert` o un `notify`
collegati a `changed` partono solo quando qualcosa è cambiato. Quando tutto
corrisponde emette `ok`. È il modello da usare per un allarme.

Le impronte da incollare in `expected` si leggono in `result.watches[].fingerprint`
dopo il primo run. Se ne possono indicare fino a dieci per oggetto: per
esempio il certificato vecchio e quello nuovo durante un rinnovo, o i
certificati dei diversi server dietro un bilanciatore.

**Lo storico dei finding** dà la seconda vista, senza pin. Per ogni oggetto
osservato il plugin emette un finding `change-watch` con l'oggetto nella Key
e le prime 16 cifre dell'impronta nel titolo. L'host registra un evento
"cambiato" quando il titolo di un finding cambia (non quando cambia solo
l'evidence): così, anche senza `expected`, ogni cambio dell'oggetto compare
nello storico del finding e nel suo elenco di eventi. Il titolo resta uguale
finché l'oggetto non cambia, quindi un run uguale al precedente non genera
eventi. Questo canale si vede a fine run, nella console e nei report: non
arriva ai nodi a valle dello stesso run, per i quali c'è `changed`.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `watches` | lista | — | Gli oggetti da sorvegliare, da 1 a 50. Obbligatorio |
| `resolver` | stringa | resolver di sistema | `ip:porta` o solo `ip` (porta 53) per gli oggetti `dns`. Gli hostname non sono ammessi |
| `drift_severity` | stringa | `medium` | Gravità del finding di un oggetto la cui impronta non è fra quelle attese |
| `max_body_bytes` | intero | 1048576 | Byte letti di una pagina; oltre, l'impronta è del solo inizio (`truncated`). Massimo 8 MiB |
| `watch_timeout_ms` | intero | 10000 | Timeout di ogni osservazione. Massimo 60000 |
| `timeout_ms` | intero | 60000 | Timeout dell'intero nodo. Massimo 120000 |

Ogni voce di `watches`:

| Campo | Tipo | Per | Descrizione |
|---|---|---|---|
| `type` | stringa | tutti | `tls`, `dns` o `http`. Obbligatorio |
| `target` | stringa | tutti | `tls`: `host`, `host:porta` o URL; `dns`: il nome; `http`: la URL `http://` o `https://`, senza credenziali. Obbligatorio |
| `id` | stringa | tutti | La Key del finding e il nome nelle uscite. Vuoto = ricavato (vedi Finding). Lettere, cifre e `. _ : / @ , + = -`, al massimo 200 caratteri, unico |
| `expected` | lista | tutti | Fino a 10 impronte SHA-256 in esadecimale: 64 cifre, maiuscole o minuscole, con o senza `:` e prefisso `sha256:` |
| `port` | intero | `tls` | Porta. Vuoto = quella del bersaglio, altrimenti 443 |
| `sni` | stringa | `tls` | Nome presentato al server. Vuoto = l'host, se non è un IP |
| `fingerprint_of` | stringa | `tls` | `certificate` (default) o `public-key` |
| `records` | lista | `dns` | Fra `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`. Vuoto = tutti |
| `ignore` | lista | `http` | Fino a 20 espressioni regolari RE2 (sintassi Go), di al massimo 500 caratteri ciascuna, applicate in ordine |
| `insecure_tls` | booleano | `http` | Accetta un certificato non valido sulla pagina https |

Un campo di un altro tipo (per esempio `ignore` su un oggetto `dns`) è un
errore di validazione, non viene ignorato.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `expected` | `any` | Facoltativo. Un oggetto `{"<id>": "<impronta>" \| ["<impronta>", ...]}` o una lista di `{"id", "expected"}`, per esempio da [constant](../PLUGINS.md) o da un file letto con `http` |
| uscita `result` | `changewatchresult` | Esito di ogni oggetto, emesso sempre |
| uscita `changed` | `alert` | `{"changes": [...], "count", "summary"}`. Solo se almeno un oggetto è cambiato |
| uscita `ok` | `status` | `true`. Solo se tutti gli oggetti sono stati osservati e nessuno è cambiato |
| uscita `findings` | `findings` | Finding `change-watch`, uno per oggetto |

`result.watches` ha una voce per oggetto con `id`, `type`, `target`,
`expected`, `status` (`unpinned`, `match`, `changed` o `error`),
`fingerprint` ed eventualmente `error`, più i dettagli del tipo:

- `tls`: `subject`, `issuer`, `serial`, `not_after`, `dns_names` (al massimo
  10), `certificate_sha256`, `fingerprint_of`;
- `dns`: `records` (le righe `TIPO dati` ordinate, al massimo 50) e `count`;
- `http`: `status`, `bytes`, `truncated`, `content_type`, `final_url` (senza
  query), `ignore_rules`.

Ogni voce di `changed.changes` ha `id`, `type`, `target`, `asset`,
`expected` e `current`.

Se un oggetto non si è potuto osservare (host giù, handshake fallito, DNS in
errore, tempo esaurito) il suo stato è `error`, `result.complete` vale
`false` e l'uscita `findings` **non emette**: il finding di quell'oggetto
sparirebbe e l'host lo darebbe per risolto. Non emette nemmeno `ok`. Un
cambio osservato su un altro oggetto è invece certo, e `changed` parte
comunque.

La UI è una tabella con le colonne `id`, `status`, `fingerprint`, `detail`.

## Finding

Kind sempre `change-watch`, un finding per oggetto osservato.

| Tipo | Asset | Key ricavata | Esempio di Key |
|---|---|---|---|
| `tls` | l'host | `tls/<host>:<porta>`, con `/public-key` per `fingerprint_of: public-key` | `tls/www.example.com:443/public-key` |
| `dns` | il nome | `dns/<nome>/<tipi separati da virgola>` | `dns/example.com/A,MX` |
| `http` | `schema://host[:porta]` | `http/<schema>://<host>[:porta]<percorso>`; con una query, `?` e le prime 8 cifre del suo SHA-256 | `http/https://www.example.com/login` |

Con `id` la Key è `id`. La query di una URL non finisce mai nella Key né
nell'evidence: può contenere un token.

| Stato | Severità | Titolo |
|---|---|---|
| senza `expected` | `info` | `Impronta di <oggetto>: <16 cifre>` |
| corrisponde | `info` | `<oggetto> corrisponde all'impronta attesa (<16 cifre>)` |
| cambiato | `drift_severity` (default `medium`) | `<oggetto> cambiato: impronta <16 cifre> diversa da quelle attese` |

In evidence: `fingerprint` (completa), `type`, i dettagli del tipo come in
`result` e, per un oggetto cambiato, `expected`. Mai il contenuto della
pagina.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Certificato e DNS del sito principale

```json
{
  "watches": [
    {"type": "tls", "target": "www.example.com", "fingerprint_of": "public-key",
     "expected": ["5f1b2c0e4a7d9e8f6a3b1c2d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071"]},
    {"type": "dns", "target": "example.com", "records": ["A", "MX"],
     "expected": ["0d4f6b8a2c1e3f5a7b9c0d2e4f6a8b1c3d5e7f9a0b2c4d6e8f1a3b5c7d9e0f21"]}
  ],
  "drift_severity": "high"
}
```

La chiave pubblica di `www.example.com` e i record A e MX del dominio,
legati alle impronte note (quelle dell'esempio sono segnaposto: si copiano da
`result` dopo il primo run). Con `public-key` un rinnovo che mantiene la
chiave non è un cambio. Se una delle impronte non corrisponde, `changed`
porta l'elenco ad [alert](alert.md) e [notify](notify.md) lo consegna.

```
change-watch ──changed──▶ alert ──alert──▶ notify
```

### Pagina di login senza parti dinamiche

```json
{"watches": [{"type": "http", "target": "https://www.example.com/login",
  "ignore": ["name=\"csrf_token\" value=\"[^\"]*\"", "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z?"]}]}
```

Il contenuto della pagina di login, senza il token CSRF e i timestamp che
cambiano a ogni richiesta. Un cambio dell'impronta può voler dire una modifica
non autorizzata: defacement, uno script di skimming iniettato, un form che
punta altrove. Senza `expected` il cambio si vede come finding "cambiato"
nello storico, e [markdown-report](markdown-report.md) lo riporta.

Per trovare le regole giuste conviene un primo giro senza `expected`: se il
finding risulta cambiato a ogni run senza che la pagina cambi, c'è ancora una
parte dinamica da togliere.

```
change-watch ──findings──▶ markdown-report ──report──▶ notify
```

### Nameserver delegati di più domini

```json
{"watches": [{"type": "dns", "target": "example.com", "records": ["NS"]},
             {"type": "dns", "target": "example.org", "records": ["NS"]}],
 "resolver": "192.0.2.53:53", "watch_timeout_ms": 5000}
```

Il record NS di ogni dominio dell'azienda, interrogato sul resolver indicato.
Un cambio di delega non pianificato è uno dei primi segni di un dominio
dirottato. Collegando `notify` alla porta `findings` con `min_severity: info`
si riceve l'elenco a ogni run; con le impronte in `expected` e `notify`
collegato a `changed`, solo quando la delega cambia.

```
change-watch ──findings──▶ notify
```

## Limiti

- Il plugin non salva nulla: senza `expected` (in configurazione o in
  ingresso) non c'è allarme immediato, solo lo storico dei finding.
- `tls`: si guarda solo il certificato foglia del primo handshake, senza
  verificarne la catena (lo fa [tls-check](tls-check.md)). Dietro un
  bilanciatore con certificati diversi l'impronta può cambiare da un run
  all'altro: indicare tutte le impronte in `expected`, o usare `public-key`
  se la chiave è la stessa.
- `dns`: i record si prendono dal resolver, senza validazione DNSSEC. Per A
  e AAAA contano i record del tipo richiesto lungo tutta la catena di CNAME.
  Un nome servito da un pool che risponde ogni volta con un sottoinsieme
  diverso (CDN, bilanciamento DNS) cambia impronta da sé.
- `http`: si legge una sola risposta, con al massimo 5 redirect seguiti. Il
  contenuto oltre `max_body_bytes` non entra nell'impronta. Non si esegue
  JavaScript: una pagina generata nel browser si vede come lo scheletro HTML
  che il server manda. Le regole `ignore` lavorano sul testo, non sul DOM.
- L'impronta di una pagina include lo status HTTP: un 503 di manutenzione è
  un cambio.
- Al massimo quattro osservazioni contemporanee: con 50 oggetti lenti può
  servire un `timeout_ms` più alto.

## Sicurezza

- Tutte le connessioni (TLS, HTTP, resolver indicato in configurazione)
  passano da `netguard`: metadata cloud e link-local sono sempre rifiutati,
  le reti private con `NETGUARD_BLOCK_PRIVATE=1`, anche dopo un redirect. Il
  resolver di sistema no: lo sceglie l'operatore.
- `tls`: si fa solo l'handshake, senza inviare dati, e la catena non viene
  verificata perché serve solo l'impronta.
- `http`: solo GET, senza cookie né credenziali. Le URL con credenziali
  (`https://utente:password@...`) sono rifiutate; la query non finisce nella
  Key, nell'evidence, nei risultati né negli errori.
- Le espressioni regolari sono RE2: tempo lineare, nessun backtracking
  catastrofico anche con un'espressione ostile. Numero e lunghezza sono
  limitati.

## Plugin collegati

- [baseline-diff](baseline-diff.md): lo stesso modello (uscita solo sulla
  differenza) per le porte aperte.
- [tls-check](tls-check.md): scadenza, catena e algoritmi del certificato
  sorvegliato.
- [dns-audit](dns-audit.md): la configurazione dei nameserver del dominio.
- [alert](alert.md) e [notify](notify.md): l'allarme a valle di `changed`.
