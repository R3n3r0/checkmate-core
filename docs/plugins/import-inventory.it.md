# import-inventory

Categoria `inventory`, binario `import-inventory` (`plugins/import_inventory`),
runtime subprocess. Non fa connessioni di rete e non richiede comandi di
sistema: basta un rootfs base.

## Cosa fa

Dichiara l'inventario atteso di un host, cioè quali porte **dovrebbero**
essere aperte, e lo emette sulla porta `baseline`. Da solo non verifica
niente: è il termine di paragone per [baseline-diff](baseline-diff.md), che
lo confronta con le porte trovate aperte da una scansione
([port-scan](port-scan.md), [nmap-scan](nmap-scan.md),
[hello-scan](hello-scan.md)).

Si configura una volta nel flow: a ogni esecuzione emette lo stesso
inventario, e il confronto a valle dice se la realtà si è allontanata da
quanto previsto.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `host` | stringa | — | Host a cui si riferisce l'inventario. Obbligatorio |
| `expected_ports` | lista di interi | — | Porte attese aperte. Per un host che non deve esporre niente scrivere `[]` |

Non ci sono altri controlli: le porte non vengono validate (né intervallo
né duplicati) e l'host non viene risolto.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| uscita `baseline` | `inventory` | `{"host": ..., "expected": [porte]}` |

Nessun ingresso. La UI mostra il baseline come JSON.

## Finding

Nessuno. I problemi li segnala il nodo di confronto a valle.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Server web: solo 80 e 443

```json
{"host": "192.0.2.10", "expected_ports": [80, 443]}
```

L'inventario di un server web pubblico. `port-scan` controlla le porte reali
dello stesso host e `baseline-diff` le confronta: se compare la 22 o la 3306,
o se la 443 si chiude, emette `drift` e `alert` fa partire la notifica.

```
import-inventory ──baseline──────┐
                                 ▼
port-scan ──open_ports──▶ baseline-diff ──drift──▶ alert ──▶ notify
```

### Server di posta con accesso SSH

```json
{"host": "mail.example.com", "expected_ports": [22, 25, 465, 587, 993]}
```

Un server di posta deve esporre SMTP (25), submission (465, 587), IMAPS (993)
e SSH per l'amministrazione. Con `nmap-scan` come scansione, ogni porta in
più (un pannello web, un database) o in meno arriva come `drift`.

```
import-inventory ──baseline──────┐
                                 ▼
nmap-scan ──open_ports──▶ baseline-diff ──drift──▶ alert ──▶ notify
```

### Host che non deve esporre nessuna porta

```json
{"host": "203.0.113.50", "expected_ports": []}
```

Per una macchina che dall'esterno deve risultare chiusa: qualunque porta
aperta trovata dalla scansione è un `drift`. La lista va scritta vuota (`[]`),
non omessa: senza il campo l'inventario arriva a `baseline-diff` senza porte
attese e il confronto fallisce con "baseline mancante".

```
import-inventory ──baseline──────┐
                                 ▼
port-scan ──open_ports──▶ baseline-diff ──drift──▶ alert
```

## Limiti

- Un host per nodo: per più host servono più nodi, oppure
  [expect](expect.md) con un CSV di attesi.
- `host` serve solo da etichetta: `baseline-diff` non controlla che la
  scansione abbia riguardato lo stesso host. Va configurato lo stesso host
  in entrambi i nodi.
- Solo porte TCP, senza protocollo né servizio atteso.
- Le porte attese devono rientrare fra quelle scansionate: una porta attesa
  che la scansione non prova risulta sempre "chiusa" (per `port-scan` il
  default è `top20`).

## Sicurezza

- Non apre connessioni e non legge file: emette solo la propria
  configurazione.
- L'inventario finisce nel risultato del run, visibile a chi vede il flow.

## Plugin collegati

- [baseline-diff](baseline-diff.md): il confronto con le porte reali.
- [port-scan](port-scan.md), [nmap-scan](nmap-scan.md),
  [hello-scan](hello-scan.md): le scansioni che forniscono `open_ports`.
- [expect](expect.md): il confronto generico, per più host o altre colonne.
- `alert`: l'allarme a valle del `drift`.
