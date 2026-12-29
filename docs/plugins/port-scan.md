# port-scan

Categoria `scan`, binario `portscan` (`plugins/portscan`), runtime subprocess.
Non richiede comandi di sistema: basta un rootfs base.

## Cosa fa

Prova ad aprire una connessione TCP (TCP connect, l'handshake completo) verso
ciascuna porta richiesta di un host, in parallelo, e riporta quali l'hanno
accettata. Non manda dati e non riconosce i servizi: per sapere *cosa* gira
su una porta servono [banner-grab](banner-grab.md) o [nmap-scan](nmap-scan.md).

Le porte si indicano con numeri, intervalli e insiemi predefiniti, in
qualunque combinazione separata da virgole (`top20,8000-8100,9443`). Il
risultato è ordinato e senza duplicati.

| Insieme | Porte |
|---|---|
| `top20` | 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080 |
| `top100` | Le 100 porte TCP più comuni (lista in `plugins/portscan/main.go`) |
| `web` | 80, 443, 8080, 8443, 8000, 8888 |
| `db` | 1433, 1521, 3306, 5432, 6379, 9200, 27017 |

Le connessioni passano da `netguard`: gli endpoint di metadata cloud e il
link-local sono bloccati, e con `NETGUARD_BLOCK_PRIVATE=1` anche loopback e
reti private. Una porta bloccata risulta chiusa.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `host` | stringa | — | IP o hostname. Vuoto = dal nodo a monte |
| `host_path` | stringa | — | Campo da cui leggere l'host se in ingresso arriva un oggetto (es. `host`, `asset.indirizzo`) |
| `ports` | stringa | `top20` | Numeri, intervalli e insiemi: `22,80,443`, `8000-8100`, `top100`, `web`, `db`. Porte 1-65535 |
| `concurrency` | intero | 64 | Connessioni contemporanee, massimo 1024. Mai più del numero di porte |
| `timeout_ms` | intero | 800 | Timeout di ciascuna connessione, massimo 30000 |
| `retries` | intero | 0 | Ritentativi, 0-5, solo sulle porte andate in timeout: un rifiuto esplicito è definitivo |

I valori oltre il massimo vengono rifiutati, non ridotti.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `host` | `any` | Host da scansionare (stringa o oggetto, vedi `host_path`) |
| uscita `result` | `scanresult` | `host`, `open`, `open_csv` (es. `"22,443"`), `closed`, `scanned`, `duration_ms` |
| uscita `open_ports` | `portlist` | Solo le porte aperte, come lista di numeri |
| uscita `findings` | `findings` | Un finding `open-port` per porta aperta |

`open_csv` è la stessa lista in forma di cella di testo, confrontabile con una
colonna di un CSV di attesi tramite `expect`. Le chiavi di `result` coincidono
con quelle di [nmap-scan](nmap-scan.md): i due scanner sono intercambiabili a
valle.

La UI è una tabella con una riga per porta provata (`port`, `open`).

## Finding

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `open-port` | `tcp/<porta>` | `info` | La porta accetta connessioni. Evidence: `scanner: tcp-connect` |

Asset: l'host. La Key è la stessa di nmap-scan, così lo storico dei finding
non cambia se si passa da uno scanner all'altro. L'uscita `findings` è emessa
sempre, anche vuota.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Porte più comuni di un server, poi banner e CVE

```json
{"host": "192.0.2.10", "ports": "top100"}
```

Prova le 100 porte più usate. Il `result` va a [banner-grab](banner-grab.md),
che interroga solo le porte aperte e ne ricava prodotto e versione; la sua
uscita `services` va a [cve-lookup](cve-lookup.md).

```
port-scan ──result──▶ banner-grab ──services──▶ cve-lookup ──findings──▶ …
```

### Porte web e database di un elenco di host

```json
{"host_path": "host", "ports": "web,db", "timeout_ms": 1500, "retries": 1}
```

Un nodo [csv](../PLUGINS.md) con colonna `host` itera riga per riga, quindi
`port-scan` gira una volta per host. Timeout più largo e un ritentativo
riducono i falsi "chiusa" sulle reti lente. `collect` raccoglie i finding e
[markdown-report](markdown-report.md) ne fa un report unico.

```
csv (host) ──out──▶ port-scan ──findings──▶ collect ──▶ markdown-report
```

### Porte aperte confrontate con quelle attese

```json
{"host": "203.0.113.5", "ports": "1-1024", "concurrency": 128}
```

`open_ports` va a [baseline-diff](baseline-diff.md) insieme all'inventario
di [import-inventory](import-inventory.md): `drift` esce solo se c'è una
porta aperta in più o una attesa che manca, e `alert` → `notify` lo
consegnano.

```
import-inventory ──baseline──▶ baseline-diff ◀──open_ports── port-scan
                                    └──drift──▶ alert ──▶ notify
```

## Limiti

- Solo TCP: niente UDP.
- Una porta filtrata (timeout) e una chiusa (rifiuto) risultano entrambe
  "non aperta"; `closed` le contiene tutte e due.
- Se nessuna porta risponde, nemmeno rifiutando la connessione, l'host è
  considerato irraggiungibile: `result.reachable` è `false` e l'uscita
  `findings` manca, così i finding `open-port` del run precedente restano
  aperti invece di risultare risolti. Basta una porta che risponde (aperta o
  rifiutata) perché la scansione conti come fatta.
- Il caso peggiore dura circa porte ÷ `concurrency` × `timeout_ms` ×
  (`retries` + 1): 65535 porte filtrate con i default sono circa 14 minuti,
  oltre il timeout di 10 minuti del nodo. Su intervalli ampi alza
  `concurrency` o restringi le porte.
- Non riconosce servizi né versioni.

## Sicurezza

- Apre e chiude subito la connessione: nessun dato applicativo viene inviato.
- Le connessioni passano da `netguard`: metadata cloud e link-local sempre
  bloccati, reti private con `NETGUARD_BLOCK_PRIVATE=1`.
- Tetti a parallelismo, ritentativi e timeout impediscono a un workflow di
  esaurire i descrittori del plugin o di tenerlo occupato per ore.
- Scansiona solo host che hai il diritto di verificare.

## Plugin collegati

- [nmap-scan](nmap-scan.md): stessa forma del risultato, con servizi e
  versioni (richiede nmap).
- [banner-grab](banner-grab.md): prodotto e versione delle porte aperte,
  senza nmap.
- [baseline-diff](baseline-diff.md), [import-inventory](import-inventory.md):
  confronto con le porte attese.
- [port-report](port-report.md): riepilogo testuale di `open_ports`.
- [hello-scan](hello-scan.md): la versione didattica di questo plugin.
