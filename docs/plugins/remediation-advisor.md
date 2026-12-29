# remediation-advisor

Categoria `transform`, binario `remediation-advisor` (`plugins/remediation`),
runtime subprocess. Non fa connessioni di rete: lavora sui finding arrivati
dai nodi a monte. Basta un rootfs base.

## Cosa fa

Per ogni finding sceglie una voce di una base di conoscenza incorporata
(`plugins/remediation/kb.json`) con i passi di rimedio in italiano, lo
sforzo stimato e i riferimenti (documentazione dei vendor, CIS, linee guida
Mozilla per TLS, OpenSSH e web, CISA KEV...). Poi raggruppa i finding in
**azioni** (una per asset e voce: due CVE da correggere sullo stesso host sono
un'azione sola) e ordina il piano.

**Scelta della voce.** Fra le voci dello stesso kind vince la più specifica:

1. una voce con `key` (glob sulla Key del finding), e fra queste quella con
   il pattern più preciso;
2. una voce con `evidence_kev: true`, che vale solo per i finding con
   `evidence.kev` vero (le CVE sfruttate attivamente hanno passi propri);
3. la voce generica del kind.

A parità vince la prima nell'ordine (prima le voci dell'utente, poi quelle
incluse). Ogni kind del catalogo in
[03-findings.md](../plugin-dev/03-findings.md#catalogo-dei-kind) ha una voce
generica; un test lo verifica. I finding di un kind senza voce finiscono in
`without_kb` e nel report, con titolo e dettaglio del finding.

**Ordine del piano.** L'impatto di un'azione è la gravità più alta dei suoi
finding. Le azioni stanno in quattro gruppi:

| Gruppo | Sforzo | Impatto |
|---|---|---|
| `quick-win` | basso | medium o più |
| `major` | medio o alto | high o critical |
| `planned` | medio o alto | fino a medium |
| `fill-in` | basso | low o info |

Nell'ordine: quick win, interventi importanti, da pianificare, minori. Dentro
un gruppo: impatto decrescente, poi le voci KEV, poi sforzo crescente, poi le
azioni con più finding, poi id e asset. Gli asset in `by_asset` sono in ordine
di impatto massimo.

I kind derivati (`risk`, `correlation`, `compliance`) vengono ignorati: il
rimedio è quello dei loro membri, che arrivano dagli scanner.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `min_severity` | testo | `low` | I finding sotto questa gravità non entrano nel piano (contati in `below_min_severity`) |
| `kb` | lista JSON (o testo che la contiene) | — | Voci aggiuntive, al massimo 100. Un `id` uguale a una voce inclusa la sostituisce |

Una voce:

```json
{"id": "hsts-interno", "kind": "http-header", "key": ["strict-transport-security"],
 "title": "Attivare HSTS sul proxy aziendale", "effort": "low",
 "steps": ["Aggiungere l'header nel template del proxy (ticket NET-123)."],
 "references": ["https://wiki.example.com/proxy"]}
```

`id` in minuscolo con trattini; `kind`, `title` e da 1 a 20 `steps`
obbligatori; `effort` fra `low`, `medium`, `high`; `references` solo URL
http(s); `evidence_kev` facoltativo.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `findings` | `findings` | Finding da trattare (obbligatorio). Va bene anche `prioritized` di `risk-score` |
| ingresso `findings_b`, `findings_c` | `findings` | Altri rami |
| uscita `plan` | `plan` | `by_asset` (per host: `asset`, `max_impact`, `actions`), `by_priority` (tutte le azioni in ordine, con `asset`), `groups` (conteggi per gruppo), `without_kb`, `below_min_severity` |
| uscita `report` | `report` | Il piano come testo markdown, in italiano |

Un'azione ha `id`, `title`, `effort`, `impact`, `group`, `steps`,
`references`, `findings` (fino a 100, con `fingerprint`, `asset`, `kind`,
`key`, `severity`, `title`) e `finding_count`. La UI è una tabella con
`group`, `impact`, `effort`, `asset`, `title`, `findings`.

## Finding

Nessuno. Un piano non è un'osservazione su un asset ma una vista sui finding
di altri nodi: se ne emettesse, un cambio della base di conoscenza o
dell'ordine produrrebbe eventi "nuovo" e "risolto" che non corrispondono a
nulla sull'asset, e riemettere i finding a monte li toglierebbe agli scanner
(vedi [03-findings.md](../plugin-dev/03-findings.md#plugin-che-arricchiscono-o-analizzano-i-finding)).
Il piano si ricalcola a ogni run, ed è nello storico dei run.

## Esempi di workflow

Dal port scan al piano, consegnato via notify:

```
nmap-scan ──findings──────────────▶ risk-score.findings     (expected_inputs: 2)
    └──result──▶ cve-lookup ──findings──▶ risk-score.findings_b
risk-score ──prioritized──▶ remediation-advisor ──report──▶ notify
```

Solo le eccezioni accettate tolte dal piano:

```
http-headers ──findings──▶ finding-filter ──kept──▶ remediation-advisor ──report──▶ notify
```

## Limiti

- Lo sforzo è una stima generica per tipo di intervento, non per ambiente.
- I passi sono generici per prodotto (nginx, Apache, Postfix, vsftpd,
  OpenSSH): per altre piattaforme vanno adattati, o sostituiti con voci in
  `kb`.

## Vedi anche

[risk-score](risk-score.md) per l'ordine di priorità in ingresso,
[finding-filter](finding-filter.md) per togliere i rischi accettati,
[llm-triage](llm-triage.md) per una sintesi da affiancare al piano.
