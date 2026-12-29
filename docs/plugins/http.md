# http

Categoria `transform`, binario `http` (`plugins/httpcall`), runtime
subprocess. Apre connessioni in uscita verso l'URL configurata; basta un
rootfs base con i certificati CA (`/etc/ssl/certs`) per le URL https.

## Cosa fa

Fa una chiamata HTTP e ne passa avanti la risposta. Ha due usi:

- **mandare fuori** i dati del workflow: un report a un webhook, un esito a
  un sistema di ticketing che non ha un plugin dedicato, un battito a un
  servizio di monitoraggio;
- **portare dentro** dati da un'API: l'elenco di host di una CMDB, le
  risorse di un inventario cloud, da percorrere poi con [split](split.md) o
  da scrivere nella pagina Asset con
  [asset-meta-sync](asset-meta-sync.md).

Il corpo della richiesta è quello di `body`, se c'è; altrimenti, per i metodi
diversi da GET, il dato in ingresso inviato come JSON (con
`Content-Type: application/json`). Una risposta JSON passa avanti già
strutturata, così [extract](extract.md) può prenderne i campi; altrimenti
passa come testo.

Per le API autenticate il token **non si scrive nella config**: si indica il
nome della variabile d'ambiente che lo contiene (`bearer_token_env`,
`basic_password_env`, `secret_headers`, `secret_query`), e l'operatore lega
ogni variabile agli host a cui può essere mandata (vedi
[Segreti](#segreti)).

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `url` | testo | — | Obbligatorio. URL http o https assoluta, con eventuale query, al massimo 4096 caratteri |
| `method` | `GET` \| `POST` \| `PUT` \| `PATCH` \| `DELETE` | `POST` | |
| `headers` | oggetto | — | Nome → valore, al massimo 50, valori senza a capo e ≤ 8 KiB. Il valore resta scritto nel workflow: **niente segreti**, per quelli c'è `secret_headers` |
| `body` | testo | vuoto | Corpo fisso, ≤ 1 MiB. Vuoto = il dato in ingresso come JSON. Con un corpo fisso il `Content-Type` va messo in `headers` |
| `timeout_ms` | intero | 15000 | Tempo massimo della chiamata, al massimo 120000 |
| `fail_on_error_status` | booleano | false | Una risposta 4xx/5xx fa fallire il nodo (con i primi 300 caratteri del corpo) invece di passare avanti |
| `bearer_token_env` | testo | — | Nome della variabile con il token: va in `Authorization: Bearer …` |
| `basic_user` | testo | — | Utente per l'autenticazione Basic (scritto nel workflow: non è un segreto) |
| `basic_password_env` | testo | — | Nome della variabile con la password Basic. Alternativo a `bearer_token_env` |
| `secret_headers` | oggetto | — | Nome dell'header → nome della variabile, es. `{"X-Api-Key": "DT_API_KEY"}`. Un header non può stare anche in `headers` |
| `secret_query` | oggetto | — | Parametro di query → nome della variabile, es. `{"key": "SHODAN_KEY"}`. Il parametro non può essere già nella URL |
| `allow_insecure_http` | booleano | false | Permette una URL http con un segreto. Solo per un laboratorio: il token viaggerebbe in chiaro |

`secret_headers` e `secret_query` insieme hanno al massimo 10 voci. I campi
sconosciuti fanno fallire il nodo, come i valori fuori scala.

### Segreti

Ogni variabile citata deve:

1. essere autorizzata in `PLUGIN_ENV_ALLOW`, altrimenti il plugin non la
   vede ([05-sandbox.md](../plugin-dev/05-sandbox.md));
2. essere **legata all'host** della URL in `HTTP_SECRET_HOSTS`, una voce
   `NOME@host` per coppia, separate da virgola. Anche `HTTP_SECRET_HOSTS` va
   in `PLUGIN_ENV_ALLOW`.

```
CMDB_TOKEN=…
DT_API_KEY=…
HTTP_SECRET_HOSTS=CMDB_TOKEN@cmdb.example.com,DT_API_KEY@dtrack.example.com
PLUGIN_ENV_ALLOW=CMDB_TOKEN,DT_API_KEY,HTTP_SECRET_HOSTS
```

Il legame è per host esatto (senza porta né sottodomini) e, a differenza
delle liste `*_ALLOWED_HOSTS` dei plugin di consegna, **una lista vuota non
vuol dire "nessun limite"**: un segreto senza legame non parte. Il motivo è
che chi può modificare un workflow sceglie la URL; senza il legame potrebbe
mandare il token di un'altra integrazione a un server suo. Lo stesso token
su due host sono due voci.

Con almeno un segreto la chiamata:

- richiede `https` (salvo `allow_insecure_http`) e una URL senza credenziali
  (`https://utente:password@…` viene rifiutata);
- **non segue i redirect**: un 3xx fa fallire il nodo, perché porterebbe
  header e query a una URL che il legame non ha approvato;
- toglie i valori dei segreti (anche in base64 e nella forma che hanno in una
  query) dagli errori e dalla risposta: un servizio che rimanda indietro il
  token non lo fa arrivare nello storico dei run.

Il nome di una variabile deve avere la forma di un nome (`CMDB_TOKEN`): un
valore incollato al posto del nome, come `Bearer abc…`, viene rifiutato senza
essere riportato.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `in` | any | Il dato da inviare (facoltativo; ignorato con GET o con `body`) |
| uscita `out` | any | Il corpo della risposta (≤ 4 MiB): strutturato se è JSON, altrimenti testo |
| uscita `status` | number | Lo status HTTP |

### Prima e dopo

`{"url": "https://cmdb.example.com/api/hosts?env=prod", "method": "GET"}`,
con la CMDB che risponde:

```json
{"data": {"hosts": ["192.0.2.10", "192.0.2.11"]}}
```

esce su `out` lo stesso oggetto, già strutturato, e su `status` `200`.
`extract {"path": "data.hosts"}` ne prende la lista.

Con `method: POST` e senza `body`, il dato in ingresso (per esempio il
report di `markdown-report`) viene inviato così:

```
POST /checkmate/report
Content-Type: application/json

"# Report dei finding\n…"
```

## Finding

Nessuno: il nodo non emette l'uscita `findings`.

## Esempi

Gli host da una CMDB, una scansione per host:

```
http (GET, fail_on_error_status) ──out──▶ extract {"path": "data.hosts"} ──out──▶ split ──out──▶ port-scan ──▶ collect ──▶ markdown-report
```

L'inventario autenticato, con i proprietari scritti nella pagina Asset:

```json
{"url": "https://cmdb.example.com/api/v2/servers", "method": "GET",
 "bearer_token_env": "CMDB_TOKEN", "headers": {"Accept": "application/json"},
 "fail_on_error_status": true}
```

```
http ──out──▶ extract {"path": "servers"} ──out──▶ asset-meta-sync {"fields": ["owner"], "dry_run": true}
```

Una chiave in un header, per un'API come Dependency-Track:

```json
{"url": "https://dtrack.example.com/api/v1/project", "method": "GET",
 "secret_headers": {"X-Api-Key": "DT_API_KEY"}}
```

Il report a un webhook:

```
port-scan ──findings──▶ markdown-report ──report──▶ http {"url": "https://hooks.example.com/checkmate/report"}
```

Un battito a fine run, con corpo fisso:

```json
{"url": "https://status.example.com/api/heartbeat/vuln-scan", "method": "POST",
 "headers": {"Content-Type": "application/json"},
 "body": "{\"source\":\"checkmate\",\"status\":\"ok\"}"}
```

## Limiti

- Risposta al massimo 4 MiB: oltre, il nodo fallisce invece di passare dati
  troncati.
- Nessun ritentativo e nessuna paginazione: una chiamata fallita fa fallire
  il nodo, e un'API paginata va chiamata pagina per pagina.
- `headers`, `secret_headers` e `secret_query` sono oggetti: nel form della
  console si scrivono come JSON.
- Niente OAuth con scambio di token: serve un token già emesso (un token di
  servizio, una chiave API).

## Sicurezza

- **Legame segreto-host**: in alternativa a `HTTP_SECRET_HOSTS`, i legami valgono anche da `PLUGIN_SECRET_HOSTS`, con le stesse forme degli altri plugin. La variabile deve essere legata all'host in `PLUGIN_SECRET_HOSTS` (`NOME@host`, vedi [SECURITY](../SECURITY.md#legame-segreto-host)): senza legame il segreto non parte e il nodo fallisce.
- Le connessioni passano da netguard: niente endpoint di metadata cloud né
  link-local, nemmeno attraverso un redirect o un DNS che cambia risposta.
  Con `NETGUARD_BLOCK_PRIVATE=1` sono bloccati anche loopback e reti private.
- Gli errori non riportano l'URL completa, che può contenere un token, né i
  valori dei segreti.
- I segreti non stanno mai nella config, quindi nemmeno nel workflow, nei
  backup o in `GET /api/workflows`; il legame `NOME@host` lo decide solo chi
  controlla l'ambiente del server.
- Header e corpo fissi (`headers`, `body`) sono scritti nel workflow e
  visibili a chi lo legge.

## Plugin collegati

[extract](extract.md) e [split](split.md) per usare una risposta,
[asset-meta-sync](asset-meta-sync.md) per scrivere proprietari e criticità,
[map-fields](map-fields.md) e [template](template.md) per preparare il
corpo, [merge](merge.md) per mandare due rami insieme. Per le destinazioni
che hanno un plugin dedicato conviene quello: `notify`,
[jira-ticket](jira-ticket.md), [github-issue](github-issue.md),
[siem-forward](siem-forward.md).
