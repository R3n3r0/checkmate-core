# 1. Avvio rapido

Obiettivo: un plugin `my-check` che verifica se un host accetta connessioni
su 443/tcp, compilato, caricato dall'host e usato in un workflow.

Requisiti: Go 1.26, il repository clonato, `curl`. Tutti i comandi si danno
dalla radice del repository.

## 1. Lo scheletro

```sh
go run ./cmd/plugin-new -name my-check -category scan -findings
```

```
creato plugins/my_check/main.go
creato plugins/my_check/main_test.go
creato plugins/my_check/README.md

Prossimi passi:
  1. scrivi la logica in plugins/my_check/main.go (cerca TODO)
  2. go test ./plugins/my_check
  3. CGO_ENABLED=0 go build -o plugins/bin/my_check ./plugins/my_check
  4. make run: il plugin compare in GET /api/plugins come my-check@subprocess
  5. per installarlo su un altro host: docs/plugin-dev/07-packaging.md
```

Opzioni del generatore:

| Flag | Default | Significato |
|---|---|---|
| `-name` | — | Nome del plugin in kebab-case (`my-check`), al massimo 64 caratteri. Diventa `Manifest.Name` |
| `-category` | — | Una delle categorie di [02-contract.md](02-contract.md#category) |
| `-dir` | `plugins/<nome con _>` | Directory da creare |
| `-findings` | spento | Aggiunge l'uscita `findings` e un finding d'esempio |
| `-module` | `go-va-continous-scanner` | Modulo che contiene `plugincontract`, per i plugin fuori da questo repository |

Il generatore non sovrascrive nulla: se uno dei file esiste già si ferma
prima di scrivere.

Cosa c'è in `main.go`:

- `config` e `configSchema`: la configurazione del nodo e il JSON Schema da
  cui la console genera il form (`target`, `timeout_ms`);
- `Manifest()`: nome, versione, categoria, porte (`target` in ingresso,
  `result` e `findings` in uscita), UI a tabella;
- `Execute()`: legge e valida la config, prende il bersaglio dalla config o
  dalla porta `target`, applica un timeout, chiama `check` e compone l'output;
- `check()`: il controllo vero, da scrivere;
- `findingsFor()`: traduce l'esito in finding;
- `var Plugin` e `main()`: i due punti d'ingresso, `.so` e subprocess.

## 2. La logica

Sostituisci `check` in `plugins/my_check/main.go` e aggiungi `errors` e `net`
agli import:

```go
func check(ctx context.Context, target string) (checkResult, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(target, "443"))
	switch {
	case err == nil:
		conn.Close()
		return checkResult{Status: "open", Detail: "443/tcp accetta connessioni"}, nil
	case errors.Is(ctx.Err(), context.Canceled):
		return checkResult{}, ctx.Err() // run annullato: non è un esito
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return checkResult{Status: "filtered", Detail: "443/tcp non risponde entro il timeout"}, nil
	default:
		return checkResult{Status: "closed", Detail: "443/tcp rifiuta la connessione"}, nil
	}
}
```

In `findingsFor`, emetti un finding solo quando c'è qualcosa da ricordare. Per
esempio, se la porta è aperta:

```go
if res.Status != "open" {
	return nil
}
f := plugincontract.Finding{
	Asset: target, Kind: "open-port", Key: "tcp/443",
	Severity: plugincontract.SeverityInfo,
	Title:    "443/tcp aperta", Port: 443, Protocol: "tcp",
}
```

`Kind` e `Key` sono l'identità del finding: vedi [03-findings.md](03-findings.md).

## 3. Test

```sh
go test ./plugins/my_check
```

I test generati provano manifest, config, porta di ingresso, input non
validi e cancellazione di `ctx`. Ora che `check` apre connessioni vere,
`TestExecuteDaIngresso` aspetta il timeout di default (5 s) su `10.0.0.1`:
aggiungi `"timeout_ms": 500` alla config dei test, o usa un listener locale
(vedi [06-testing.md](06-testing.md)).

## 4. Build e caricamento in sviluppo

```sh
CGO_ENABLED=0 go build -o plugins/bin/my_check ./plugins/my_check
make run
```

All'avvio l'host installa ogni eseguibile in `PLUGIN_DIR` (default
`plugins/bin`) come subprocess non fidato, e ogni `.so` come fidato. I plugin
messi lì dall'operatore non hanno bisogno di un rootfs. Nei log:

```
plugin installato: my-check@subprocess (runtime=subprocess, trust=untrusted)
```

`make run` ricompila i plugin del Makefile ma non tocca gli altri file in
`plugins/bin`: dopo una modifica ricompila il tuo e riavvia l'host.

Verifica e prova diretta:

```sh
curl -s http://localhost:8080/api/plugins | jq '.[] | select(.id=="my-check@subprocess") | .manifest.outputs'

curl -s -H 'Content-Type: application/json' http://localhost:8080/api/plugins/execute \
     -d '{"id":"my-check@subprocess","config":{"target":"example.com"},"timeout_ms":10000}'
```

`/api/plugins/execute` accetta `{id, config, data, timeout_ms}`; senza
`timeout_ms` il limite è 30 s, al massimo 10 minuti. Con `API_TOKEN`
impostato aggiungi `-H "Authorization: Bearer $API_TOKEN"`.

## 5. In un workflow

Un nodo è un'istanza del plugin con la sua config; un edge collega una porta
d'uscita a una porta d'ingresso di tipo compatibile. Qui `split` manda gli host
uno alla volta a `my-check`, e `collect` raccoglie i risultati in una lista:

```sh
curl -s -H 'Content-Type: application/json' http://localhost:8080/api/workflows -d '{
  "name": "443 su tre host",
  "nodes": [
    {"key": "hosts", "name": "Host",    "plugin_id": "constant@subprocess",
     "config": {"value": "example.com,example.org,127.0.0.1"}},
    {"key": "split", "name": "Uno alla volta", "plugin_id": "split@subprocess",
     "config": {"separator": ","}},
    {"key": "check", "name": "443",     "plugin_id": "my-check@subprocess",
     "config": {"timeout_ms": 2000}},
    {"key": "coll",  "name": "Raccolta", "plugin_id": "collect@subprocess"}
  ],
  "edges": [
    {"from_key": "hosts", "from_port": "out",    "to_key": "split", "to_port": "in"},
    {"from_key": "split", "from_port": "out",    "to_key": "check", "to_port": "target"},
    {"from_key": "check", "from_port": "result", "to_key": "coll",  "to_port": "in"}
  ]
}'

curl -s -X POST http://localhost:8080/api/workflows/<id>/run
```

Le porte e i campi di `constant` si leggono da `GET /api/plugins`, come per
ogni plugin. La risposta del run contiene lo stato del run e un `node_runs`
per ogni esecuzione di nodo: `my-check` compare tre volte, con `iteration`
`0`, `1`, `2`, e `collect` una volta sola con la lista dei tre `result`. Come
funzionano iterazioni e raccolte: [02-contract.md](02-contract.md#iterazioni-items-itemsport-e-collects).

Lo stesso workflow si disegna dalla console web su <http://localhost:8080/>:
il form del nodo `my-check` è generato da `configSchema`.

## 6. Installazione su un altro host

Su un host di produzione il plugin si installa via API, non copiandolo in
`PLUGIN_DIR`. Un plugin non fidato deve girare in un rootfs: per un binario
statico basta il rootfs base, da preparare una volta (da root, per creare
`/dev/null`):

```sh
make rootfs NAME=base
CGO_ENABLED=0 go build -trimpath -o my_check ./plugins/my_check
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
     -F file=@my_check -F runtime=subprocess -F trust=untrusted -F rootfs=base \
     http://localhost:8080/api/plugins/install
```

Il chroot richiede che l'host giri come root. In sviluppo, su una macchina
dove non è così, `PLUGIN_ALLOW_UNSANDBOXED=1` ammette l'upload senza rootfs.
Firma, `install-repo` e versioni: [07-packaging.md](07-packaging.md).
