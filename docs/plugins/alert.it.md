# alert

Prepara un allarme strutturato (titolo, gravità, sommario, impronta) a
partire da un dato qualunque, e lo lascia passare solo se la gravità è
almeno `min_severity`. **Non invia nulla**: l'allarme va collegato a
[notify](notify.md), che lo consegna via webhook, Slack o email.

Sotto la soglia il nodo non emette l'uscita `alert`: l'engine considera il
ramo a valle non attivato, e la notifica non parte proprio.

## Quando serve, e quando no

- **Per i finding non serve.** Hanno già una gravità: si collega l'uscita
  `findings` dello scanner direttamente alla porta `findings` di `notify` e
  si sceglie lì `min_severity`. Il messaggio elenca i finding uno per uno;
  passando da `alert` diventerebbero un blocco JSON nel sommario.
- **Serve per i dati senza gravità**: un drift di `baseline-diff`, un esito
  di `expect`, una risposta di `http`, l'uscita di `llm-router`. Qui è
  `alert` a decidere quanto è grave (`severity` fissa o `severity_path` dal
  dato) e a dare un'impronta stabile fra un run e l'altro.
- Resta valido nei flow già salvati che fanno `scan → alert → notify`.

## Ingresso

Porta `drift` (tipo `any`), obbligatoria. Il nome è rimasto per non rompere
i flow salvati, ma accetta qualunque dato.

## Configurazione

| Campo | Tipo | Default | Note |
|---|---|---|---|
| `title` | stringa | `Allarme` | |
| `severity` | gravità | `high` | Gravità fissa |
| `severity_path` | stringa | — | Percorso da cui leggere la gravità nel dato, es. `risultato.livello`. Vince su `severity`; se non porta a una gravità valida si usa `severity` |
| `summary_path` | stringa | — | Percorso della riga leggibile. Vuoto = `[SEVERITÀ] titolo → <JSON del dato, ≤ 300 caratteri>` |
| `min_severity` | gravità | `info` | Sotto questa soglia il nodo non emette `alert` |
| `fingerprint_path` | stringa | — | Campo che identifica l'allarme fra esecuzioni diverse. Vuoto = hash del contenuto (chiavi ordinate) |

## Uscite

| Porta | Contenuto |
|---|---|
| `alert` | `{"title", "severity", "summary", "fingerprint", "details"}`, dove `details` è il dato in ingresso. Assente sotto la soglia |
| `severity` | La gravità assegnata, sempre presente |

La UI mostra la gravità e il sommario.

## Esempi

### Allarme sul drift delle porte

```json
{"title": "Porte diverse dal previsto", "severity": "high", "summary_path": "host", "fingerprint_path": "host"}
```

[baseline-diff](baseline-diff.md) emette `drift` solo se le porte aperte
differiscono dall'inventario atteso. L'impronta sull'host fa riconoscere lo
stesso allarme fra un giro e l'altro.

```
import-inventory ─┐
port-scan ────────┴▶ baseline-diff ─drift─▶ alert ─alert─▶ notify
```

### Allarme sulle differenze da una tabella attesa

```json
{"title": "Risultati diversi dagli attesi", "severity": "medium", "min_severity": "medium"}
```

Dopo [expect](expect.md), la notifica parte solo se qualche riga è diversa
dal previsto.

```
csv ─▶ reach ─▶ collect ─▶ expect ─drift─▶ alert ─alert─▶ notify
```

## Esempi di workflow

Un drift di porte rispetto al baseline:

```
baseline-diff ──drift──▶ alert (severity: high) ──alert──▶ notify (channel: slack)
```

Il confronto con un inventario atteso:

```
csv ──▶ nmap-scan ──▶ collect ──▶ expect ──▶ alert (severity_path: livello, min_severity: medium) ──▶ notify
```

Per i finding, invece, senza `alert`:

```
nmap-scan ──findings──▶ notify (min_severity: high)
```
