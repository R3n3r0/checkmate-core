# markdown-report

Trasforma una lista di finding in un report di testo, in Markdown o testo
semplice, da mandare a `notify`, a un'email, a un LLM o da leggere nella
console. Non apre connessioni e non ha segreti.

Il nodo **non** emette un'uscita `findings`: la ripeterebbe soltanto, e
l'host considererebbe questo nodo proprietario di quei finding.

## Ingresso

Porta `findings` (tipo `findings`), obbligatoria: come
[jira-ticket](jira-ticket.md#ingresso).

## Il report

1. **Titolo** e una riga di sintesi: quanti finding, su quanti asset, con
   quale soglia.
2. **Riepilogo**: una tabella con il numero di finding per gravità, dalla
   soglia in su, e il totale.
3. **I più gravi**: i primi `top_n` finding, con gravità, asset, porta,
   titolo e kind.
4. **Per asset**: un paragrafo per asset, dal più grave (gravità massima,
   poi numero di finding, poi nome), con l'elenco dei suoi finding e, con
   `include_detail`, il dettaglio troncato a 300 caratteri.

Con `format: text` le tabelle sono allineate a spazi e i titoli sottolineati.

```markdown
# Report dei finding

4 finding su 2 asset (gravità minima: info).

## Riepilogo

| Gravità | Finding |
|---|---:|
| CRITICAL | 1 |
| HIGH | 1 |
...
```

## Configurazione

| Campo | Tipo | Default | Note |
|---|---|---|---|
| `format` | `markdown` \| `text` | `markdown` | |
| `title` | stringa | `Report dei finding` | ≤ 200 caratteri |
| `min_severity` | gravità | `info` | |
| `top_n` | intero | 10 | Massimo 100; `-1` toglie la sezione |
| `group_by_asset` | booleano | true | |
| `max_assets` | intero | 50 | Massimo 500. Oltre, una riga dice quanti ne mancano |
| `max_per_asset` | intero | 20 | Massimo 200 |
| `include_detail` | booleano | false | |

## Uscite

| Porta | Contenuto |
|---|---|
| `report` | Il testo (tipo `report`, come `port-report` e `template`) |
| `summary` | `total`, `by_severity`, `assets`, `below_threshold`, `discarded`, `duplicates`, `overflow`, `format` |

La UI mostra il report come testo. Il report è deterministico: a parità di
finding, lo stesso testo.

## Campi non fidati

Asset, titoli, chiavi e dettagli vengono da ciò che si è scansionato
(banner, header, nomi nei certificati). In Markdown ogni campo passa da un
escape dei caratteri speciali di CommonMark/GFM, quindi un titolo come
`![x](http://attaccante/p.png)` o `<img src=x onerror=…>` resta testo: niente
immagini caricate da chi legge, niente link, HTML, intestazioni o colonne di
tabella in più. Gli a capo diventano spazi. Nel testo semplice si tolgono
solo i caratteri di controllo.

`@` e `#` non vengono neutralizzati: se il report finisce in un sistema che
interpreta le menzioni (un issue GitHub), meglio usare `github-issue`, che lo
fa.

## Esempi di workflow

```
port-scan ──findings──▶ markdown-report ──report──▶ notify (channel: email)
```

Report settimanale di un inventario: [collect](collect.md) chiude il ciclo
e il report è uno solo.

```
csv ──out──▶ nmap-scan ──findings──▶ collect ──out──▶ markdown-report ──report──▶ notify
  {"title": "Report settimanale delle vulnerabilità", "min_severity": "low"}
```

Solo i problemi gravi, in testo semplice per una chat che non mostra il
Markdown: `{"format": "text", "min_severity": "high", "top_n": 5, "group_by_asset": false}`.

Report completo per l'audit, archiviato con [http](http.md):

```
subdomain-enum ──subdomain──▶ tls-check ──findings──▶ collect ──out──▶ markdown-report ──report──▶ http
  {"title": "Esposizione TLS dei sottodomini", "include_detail": true, "max_assets": 200, "max_per_asset": 50}
```

## Limiti

- Il report descrive i finding di questo run: non confronta con il run
  precedente (nuovi, risolti). Lo storico è nella pagina dei finding.
- Le sezioni sono fisse; per un messaggio breve e su misura c'è
  [template](template.md), che però non fa escape dei campi.
- Un report molto grande può superare il limite del canale di destinazione
  (Slack, email): conviene `min_severity`, `top_n` e `max_assets` più bassi.

## Vedi anche

[collect](collect.md) per un report unico dopo un ciclo,
[finding-filter](finding-filter.md) per togliere i rischi accettati,
[risk-score](risk-score.md) e [remediation-advisor](remediation-advisor.md)
per priorità e piano, [llm-triage](llm-triage.md) per una sintesi scritta da
un modello.
