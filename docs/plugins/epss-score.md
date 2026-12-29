# epss-score

Categoria `scan`, binario `epss-score` (`plugins/epss`), runtime subprocess.
Non richiede comandi di sistema né chiavi: basta un rootfs base e l'accesso
HTTPS a `api.first.org`.

Arricchisce i finding CVE arrivati da monte con l'**EPSS** di FIRST
(Exploit Prediction Scoring System): la probabilità stimata che la CVE venga
sfruttata nei 30 giorni successivi, e il suo percentile fra tutte le CVE. Le
CVE con EPSS pari o superiore alla soglia salgono ad almeno la gravità
configurata.

API: `GET https://api.first.org/data/v1/epss?cve=CVE-…,CVE-…`, a blocchi di
100 CVE per richiesta, senza chiave.

È un plugin di arricchimento: passa a valle tutti i finding in ingresso. Le
regole (quando esce `findings`, chi diventa proprietario dei finding, i
limiti) sono in
[kev-check: Passaggio dei finding e proprietà](kev-check.md#passaggio-dei-finding-e-proprietà).

## Quali finding riguarda

Come `kev-check`: `kind: cve` con key `CVE-AAAA-NNNN`, `kind: package-vuln`
la cui key finisce con un ID CVE, e `scanner-vuln`, `vendor-advisory` e
`ssvc` con le CVE di `evidence.cves`. Con più CVE conta la più probabile da
sfruttare: il suo EPSS decide la soglia ed `evidence.epss.cve` dice quale è.
Gli altri passano invariati.

## Ingresso

| Porta | Tipo | Contenuto |
|---|---|---|
| `findings` | `findings` | La lista dei finding da arricchire (obbligatoria) |

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `threshold` | numero | 0.5 | 0–1. EPSS ≥ soglia → gravità almeno `severity` |
| `percentile_threshold` | numero | — | 0–1, facoltativa. Anche un percentile ≥ soglia alza la gravità. Assente o 0 = non usata |
| `severity` | `critical` \| `high` \| `medium` \| `low` | `high` | Gravità minima oltre soglia. Non abbassa mai |
| `max_cves` | intero | 1000 | 1–5000. CVE distinte per esecuzione: oltre, errore |
| `timeout_ms` | intero | 120000 | Massimo 120000 |

## Uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| `findings` | `findings` | Tutti i finding; ogni CVE con un punteggio riceve `evidence.epss`. Assente se anche un solo blocco è fallito |
| `matched` | `findings` | Solo le CVE oltre soglia |
| `unchecked` | `findings` | I finding in ingresso invariati, solo quando `findings` manca |
| `result` | `any` | Una riga per CVE con punteggio: `cve`, `epss`, `percentile`, `date`, `over_threshold` (`si`/`no`), `assets` |
| `summary` | `any` | `input`, `discarded`, `cves`, `scored`, `matched`, `requests`, `threshold`, `source_ok`, `warnings` |

## Arricchimento

- `evidence.epss`: `epss`, `percentile` (numeri 0–1), `date` (il giorno del
  modello), `threshold`. Lo ricevono tutte le CVE con un punteggio, anche
  sotto soglia;
- oltre soglia, `severity` = la più alta fra quella in ingresso e
  `severity` della config;
- `references`: si aggiunge `https://www.first.org/epss/`;
- asset, kind, key e titolo non cambiano.

Una CVE che FIRST non conosce (troppo recente, o rifiutata) non ha punteggio:
passa invariata e il controllo vale comunque come fatto.

L'evidence `epss` si salva nel finding solo quando la gravità sale (vedi i
limiti in kev-check). Sotto soglia resta nell'uscita del nodo e nei nodi a
valle.

## Limiti di richiesta

FIRST non pubblica un limite preciso per l'accesso pubblico. Il plugin fa al
massimo 30 richieste al minuto, cioè 3000 CVE, condivise fra le esecuzioni
dello stesso processo. Un 429 o un blocco fallito fermano il controllo: niente
`findings`.

Tetti: 2 MiB per risposta. Punteggi fuori da 0–1 o non numerici rendono la
risposta non valida.

`EPSS_SCORE_URL` sostituisce la URL dell'API. Esiste per i test e non è
nella config del nodo.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Probabilità di sfruttamento delle CVE trovate

```json
{}
```

Con la config di default ogni CVE riceve EPSS e percentile in evidence, e
quelle con EPSS ≥ 0.5 salgono ad almeno `high`. Una CVE `medium` per il CVSS
ma con EPSS 0.93 diventa `high`; se è anche nel KEV è già `critical` e resta
tale.

```
nmap-scan ──result──▶ cve-lookup ──findings──▶ kev-check ──findings──▶ epss-score ──findings──▶ markdown-report
```

### Soglia prudente con il percentile

```json
{"threshold": 0.1, "percentile_threshold": 0.95, "severity": "high"}
```

Per un perimetro esposto a Internet. La maggior parte delle CVE ha un EPSS
molto basso: una soglia di 0.1, insieme al 95° percentile (il 5% più
probabile di tutte le CVE), porta a `high` molte più CVE della soglia di
default.

```
shodan-host ──findings──▶ epss-score ──findings──▶ finding-filter ──kept──▶ notify
```

[shodan-host](shodan-host.md) dà le CVE che Internet vede,
[finding-filter](finding-filter.md) toglie i rischi accettati prima
dell'avviso.

### Solo le CVE più probabili verso i ticket

```json
{"threshold": 0.7, "severity": "critical"}
```

La porta `matched` porta solo le CVE oltre soglia: collegata a
[jira-ticket](jira-ticket.md) apre un issue solo per quelle, mentre
`findings` prosegue con la lista completa.

```
cve-lookup ──findings──▶ epss-score ──matched──▶ jira-ticket
```

## Limiti

- L'EPSS stima la probabilità di sfruttamento **in generale**, non
  sull'asset: un servizio non esposto a Internet ha un rischio minore.
- Il punteggio si aggiorna ogni giorno. Una soglia vicina al valore di una
  CVE può farla salire e scendere fra un run e l'altro, e ogni volta il
  finding risulta "cambiato".
- Oltre `max_cves` CVE distinte il nodo fallisce: va filtrato a monte o
  alzato il limite.

## Sicurezza

- Non contatta gli asset. A FIRST arrivano solo gli ID delle CVE, mai asset,
  host o altri dati dei finding.
- Le richieste passano da `netguard`; i redirect verso un altro host sono
  rifiutati. La URL dell'API non è configurabile dal nodo.

## Plugin collegati

- [cve-lookup](cve-lookup.md), [osv-lookup](osv-lookup.md),
  [shodan-host](shodan-host.md): le sorgenti dei finding CVE.
- [kev-check](kev-check.md): le CVE sfruttate attivamente, da mettere in
  catena prima o dopo.
- [risk-score](risk-score.md): usa EPSS e KEV per ordinare i finding.
- [jira-ticket](jira-ticket.md), [markdown-report](markdown-report.md),
  `notify`: ticket, report e avvisi.
