# expect

Categoria `diff`, binario `expect` (`plugins/expect`), runtime subprocess.
Non fa connessioni di rete e non richiede comandi di sistema: basta un rootfs
base.

## Cosa fa

Confronta due tabelle riga per riga:

- `actual`: i risultati reali, di solito una lista di oggetti raccolta da
  `collect` dopo un ciclo (un `port-scan`, un `reach`, un `tls-check` per
  riga), oppure un oggetto solo;
- `expected`: la tabella attesa, di solito un nodo `csv` in modo `table`.

Le righe si accoppiano per la colonna chiave (`key`, ed `expected_key` se nel
CSV si chiama diversamente). Per ogni riga attesa:

- se non c'è la riga reale corrispondente l'esito è `mancante`;
- altrimenti si confronta ogni colonna di `compare`: esito `ok` o `diverso`.

Ogni riga reale senza corrispondenza negli attesi ha esito `non previsto`.

I valori si confrontano come testo, così un numero o un booleano prodotto da
un plugin corrisponde alla stessa cosa scritta in un CSV (`true`, `443`). Le
liste diventano elenchi separati da virgola. Con `as_set` un campo si
confronta come insieme: `"22,443"`, `"443, 22"` e la lista `[443, 22]` sono
uguali. I campi si possono indicare con un percorso puntato
(`asset.indirizzo`).

È un nodo **condizionale**: emette su `drift` solo se c'è almeno una
differenza, altrimenti su `ok`. L'engine non esegue i nodi a valle di una
porta che non ha emesso, quindi un `alert` collegato a `drift` parte solo
quando qualcosa non torna. È il caso generale di
[baseline-diff](baseline-diff.md), che sa confrontare solo porte di un host
contro un inventario.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `key` | stringa | — | Colonna che identifica la riga, es. `host`. Obbligatorio |
| `expected_key` | stringa | `key` | Nome della colonna chiave negli attesi, se diverso |
| `compare` | lista di stringhe | — | Colonne da confrontare: `campo` se il nome coincide, `campo_reale=campo_atteso` se no. Obbligatorio, almeno una |
| `as_set` | lista di stringhe | — | Campi (nome lato reale) da confrontare come insiemi: l'ordine e gli spazi non contano. Separatori ammessi in un testo: virgola, punto e virgola, spazio, tab, a capo |
| `ignore_missing` | booleano | `false` | Una riga attesa senza riga reale non è una differenza |
| `ignore_extra` | booleano | `false` | Una riga reale non prevista non è una differenza |
| `case_insensitive` | booleano | `false` | Ignora maiuscole e minuscole, sia nelle chiavi sia nei valori |

Il nodo fallisce se manca `key` o `compare`, se una voce di `compare` è
`a=` o `=b`, se manca uno dei due ingressi, o se una riga non ha la colonna
chiave (o la ha vuota).

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `actual` | `any` | Risultati reali: lista di oggetti o un oggetto solo. Obbligatorio |
| ingresso `expected` | `any` | Tabella attesa: lista di oggetti. Obbligatorio |
| uscita `drift` | `alert` | `summary` (riassunto leggibile, prime 4 differenze), `differences`, `count`. Solo se c'è una differenza |
| uscita `ok` | `status` | `"N righe conformi"`. Solo se tutto corrisponde |
| uscita `report` | `any` | `rows` (tutti i confronti), `confrontate`, `differenze`. Emesso sempre |

Le righe sono in ordine di chiave: due run sugli stessi dati producono lo
stesso `drift`. La UI è una tabella con le colonne `key`, `esito`, `campo`,
`atteso`, `reale`.

## Finding

Nessuno: il risultato è il `drift`, da trasformare in allarme con `alert`.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Porte aperte di più host contro un CSV di inventario

```json
{"key": "host", "compare": ["open=porte"], "as_set": ["open"]}
```

Un `csv` con l'elenco degli host fa girare [port-scan](port-scan.md) una
volta per host (con `host_path: "host"`, perché riceve la riga del CSV); `collect` raccoglie i `result` (`{"host", "open": [...]}`) e
li manda su `actual`. Un secondo `csv`, in modo `table`, contiene gli attesi:

```
host,porte
192.0.2.10,"80,443"
192.0.2.11,"22,443"
```

`as_set` fa ignorare l'ordine: `[443, 80]` e `"80,443"` sono uguali. `drift`
parte per ogni host con porte diverse, previsto ma non scansionato, o
scansionato ma non previsto.

```
csv (host) ──▶ port-scan ──result──▶ collect ──▶ expect.actual
csv (attesi, mode table) ───────────────────────▶ expect.expected
expect ──drift──▶ alert ──▶ notify
```

### Raggiungibilità dei domini attesi

```json
{"key": "target", "expected_key": "dominio", "compare": ["reachable=raggiungibile"], "ignore_extra": true}
```

[reach](reach.md) controlla ogni dominio dell'elenco (con `target_path`
sulla colonna del CSV) e `collect` raccoglie i `result`
(con `target` e `reachable`). Il CSV degli attesi ha colonne `dominio` e
`raggiungibile`:

```
dominio,raggiungibile
www.example.com,true
intranet.example.com,false
```

Un sito che va giù, o un servizio interno che diventa raggiungibile da fuori,
è una riga `diverso`. Con `ignore_extra` un dominio controllato ma assente
dal CSV non conta.

```
csv (dominio) ──▶ reach ──result──▶ collect ──▶ expect.actual
csv (attesi, mode table) ──────────────────────▶ expect.expected
expect ──drift──▶ alert ──▶ notify
```

### Versione TLS negoziata per ogni sito

```json
{"key": "host", "compare": ["tls_version=tls"], "case_insensitive": true}
```

[tls-check](tls-check.md) gira per ogni sito (con `host_path: "host"`) e
riporta in `result` la
versione negoziata (`"TLS 1.3"`). Il CSV degli attesi ha colonne `host` e
`tls`; con `case_insensitive` anche `tls 1.3` scritto a mano corrisponde. Un
sito che scende a TLS 1.2 compare come riga `diverso`.

```
csv (host) ──▶ tls-check ──result──▶ collect ──▶ expect.actual
csv (attesi, mode table) ───────────────────────▶ expect.expected
expect ──drift──▶ alert
```

Nel `result` di tls-check `host` è il solo nome, senza porta né schema: nel
CSV degli attesi va scritto allo stesso modo.

## Limiti

- Confronto per uguaglianza di testo: niente soglie, intervalli o
  espressioni regolari (`status` 200 o 301 non si esprime con una riga).
- Le chiavi devono coincidere esattamente (a meno di maiuscole con
  `case_insensitive`): `example.com` e `example.com:443` sono righe
  diverse.
- Se due righe hanno la stessa chiave vale l'ultima: le precedenti vengono
  ignorate senza avviso.
- Un campo assente e un campo vuoto si confrontano allo stesso modo (testo
  vuoto); nella UI compaiono come `—`.
- Una tabella vuota (nessuna riga reale, o un CSV di attesi senza righe)
  fa fallire il nodo con "nessuna riga", invece di produrre un `drift`.
- `actual` deve contenere tutti i risultati del run: senza `collect` a
  valle del ciclo, `expect` girerebbe una volta per riga e ogni altra riga
  attesa risulterebbe `mancante`.

## Sicurezza

- Non apre connessioni e non legge file: lavora solo sui dati in ingresso.
- `drift` e `report` riportano i valori confrontati: se una colonna
  contiene dati riservati, finiscono nell'allarme e nel risultato del run.

## Plugin collegati

- [baseline-diff](baseline-diff.md): il caso particolare, porte di un host
  contro [import-inventory](import-inventory.md).
- [port-scan](port-scan.md), [reach](reach.md), [tls-check](tls-check.md):
  produttori tipici di `actual`.
- `csv`, `collect`, `alert`, `notify` ([PLUGINS.md](../PLUGINS.md)): la
  tabella attesa, la raccolta del ciclo, l'allarme e la sua consegna.
