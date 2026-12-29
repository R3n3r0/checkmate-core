# reach

Categoria `healthcheck`, binario `reach` (`plugins/reach`), runtime
subprocess. Non richiede comandi di sistema: basta un rootfs base (con i
certificati CA in `/etc/ssl/certs` per verificare HTTPS).

## Cosa fa

Verifica se un dominio o un servizio è raggiungibile, a tre livelli
(`mode`):

| Modo | Controllo | Raggiungibile se |
|---|---|---|
| `dns` | Risolve il nome | Il nome ha almeno un indirizzo |
| `tcp` | Risolve e apre una connessione TCP sulla porta | La connessione riesce |
| `http` (default) | Risolve e fa una `GET` alla URL | Il server risponde; con `expect_status`, solo con uno degli status indicati |

Un dominio nudo in modo `http` diventa `https://<dominio>`. Sulle risposte
HTTPS riporta anche la scadenza del certificato del server.

L'esito esce su due porte diverse, `up` o `down`: il flow si dirama senza un
nodo di condizione, e i nodi a valle del ramo che non ha emesso non vengono
eseguiti. Un bersaglio irraggiungibile non fa fallire il nodo: è il
risultato.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `target` | stringa | — | Dominio, `host:porta` o URL. Vuoto = dal nodo a monte |
| `target_path` | stringa | — | Campo da cui leggerlo se in ingresso arriva un oggetto (es. `domain`) |
| `mode` | `http` \| `tcp` \| `dns` | `http` | Livello del controllo. Un valore diverso vale come `http` |
| `port` | intero | dalla URL, altrimenti 443 (80 con `http://`) | Porta del modo `tcp`. Nel modo `http` conta la porta della URL |
| `expect_status` | lista di interi | — | Status HTTP che contano come raggiungibile. Vuoto = qualunque risposta, anche un 500 |
| `timeout_ms` | intero | 8000 | Timeout dell'intero controllo (DNS + connessione + risposta) |
| `no_redirect` | booleano | `false` | Non seguire i redirect: conta lo status del primo 3xx |
| `insecure_tls` | booleano | `false` | Accetta certificati non validi. La scadenza viene riportata comunque |

Senza `insecure_tls` un certificato non valido (scaduto, autofirmato, nome
sbagliato) fa uscire su `down` con l'errore nel `detail`.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `target` | `any` | Dominio o URL (stringa o oggetto, vedi `target_path`) |
| uscita `result` | `reachresult` | Esito completo, emesso sempre |
| uscita `up` | `reachresult` | Lo stesso esito, solo se raggiungibile |
| uscita `down` | `reachresult` | Lo stesso esito, solo se non raggiungibile |

L'esito contiene `target`, `mode`, `host`, `reachable`, `resolved` (gli
indirizzi), `status` (HTTP), `latency_ms`, `detail` (status HTTP o motivo
dell'errore, es. `DNS: no such host`), `port` (modo `tcp`) e, sulle risposte
HTTPS, `tls_expires` e `tls_days_left`.

La UI è una tabella con `target`, `reachable`, `status`, `latency_ms`,
`detail`. Non emette finding: per i problemi del certificato come finding
usa [tls-check](tls-check.md).

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Sito che deve rispondere 200, con avviso se è giù

```json
{"target": "https://www.example.com/", "expect_status": [200], "timeout_ms": 5000}
```

Controllo periodico di disponibilità. Solo un 200 (dopo gli eventuali
redirect) conta come raggiungibile: un 500, un errore TLS o un timeout escono
su `down`, che va ad `alert` e `notify`.

```
reach ──down──▶ alert ──▶ notify
```

### Porta di un servizio interno

```json
{"target": "db.example.com", "mode": "tcp", "port": 5432, "timeout_ms": 3000}
```

In modo `tcp` non si manda nessuna richiesta: basta che la porta accetti la
connessione. Utile per database e servizi non HTTP. `template` compone il
messaggio con `host`, `port` e `detail`.

```
reach ──down──▶ template ──out──▶ notify
```

### Elenco di domini: certificato solo per quelli che rispondono

```json
{"target_path": "domain", "mode": "http"}
```

Un nodo [csv](../PLUGINS.md) con colonna `domain` itera riga per riga. I
domini che rispondono escono su `up` e vanno a [tls-check](tls-check.md),
configurato con `"host_path": "host"` per leggere l'host dall'esito; i
domini giù si fermano lì. `collect` e [markdown-report](markdown-report.md)
raccolgono i finding di tls-check.

```
csv (domain) ──out──▶ reach ──up──▶ tls-check ──findings──▶ collect ──▶ markdown-report
```

## Limiti

- Controlla solo il primo indirizzo a cui la connessione riesce; non
  verifica ogni indirizzo dietro un nome.
- La scadenza del certificato è informativa: `reach` non diventa `down` per
  un certificato in scadenza, solo per uno non valido.
- Del corpo della risposta HTTP legge al massimo 32 KiB, scartandoli: non ne
  verifica il contenuto.
- `timeout_ms` non ha un massimo proprio; vale comunque il timeout del nodo.

## Sicurezza

- Le connessioni TCP e HTTP passano da `netguard`: metadata cloud e
  link-local sono sempre bloccati, le reti private con
  `NETGUARD_BLOCK_PRIVATE=1`. Un bersaglio bloccato esce su `down` con il
  motivo. Anche i redirect sono limitati da netguard.
- La risoluzione DNS usa il resolver di sistema e non contatta il bersaglio.
- `insecure_tls` disattiva la verifica del certificato: usalo solo per
  sorvegliare servizi con certificati interni, mai per mandare dati.

## Plugin collegati

- [tls-check](tls-check.md): verifica completa del certificato, con finding.
- [http-headers](http-headers.md): header di sicurezza dello stesso sito.
- [port-scan](port-scan.md): metterlo dopo `reach` evita di chiudere i
  finding `open-port` quando l'host è solo spento.
- `alert`, `notify`, `template`: per trasformare `down` in un avviso
  (vedi [PLUGINS.md](../PLUGINS.md)).
