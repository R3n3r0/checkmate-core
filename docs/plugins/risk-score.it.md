# risk-score

Categoria `transform`, binario `risk-score` (`plugins/riskscore`), runtime
subprocess. Non fa connessioni di rete: lavora sui finding arrivati dai nodi a
monte. Basta un rootfs base.

## Cosa calcola

Un punteggio per ogni finding e uno per ogni asset, con la scomposizione dei
fattori. La formula è fissa e deterministica: a parità di ingresso e di config
l'uscita è identica, nello stesso ordine.

```
punteggio(finding) = peso(gravità) × sfruttabilità × esposizione × criticità(asset)
```

| Fattore | Valore | Note |
|---|---|---|
| peso | info 0, low 1, medium 4, high 7, critical 10 | Sostituibili con `severity_weights` |
| sfruttabilità | 1, ×`kev_factor` (2) se `evidence.kev` è vero, altrimenti ×`exploit_factor` (1,5) se `evidence.exploit_public` è vero; poi ×(1 + EPSS) se c'è `evidence.epss` | `kev` vale vero per `true`, `"true"`, `"yes"`, un numero ≠ 0 o un oggetto non vuoto (i dettagli del catalogo KEV). `exploit_public` lo mette [exploit-intel](exploit-intel.md) quando esiste un exploit pubblico (Exploit-DB, Metasploit, PoC su GitHub): conta meno del KEV, che dice che la CVE è già sfruttata, e con il KEV non si somma. `epss-score` è una probabilità 0–1; un valore fra 1 e 100 vale come percentuale; un oggetto con `score` o `epss` è accettato. I fattori si moltiplicano |
| esposizione | ×`exposure_internet` (2) se sullo stesso host c'è un finding `internet-exposure` senza porta o sulla stessa porta; altrimenti ×`exposure_open_port` (1,5) se c'è un `open-port` sulla stessa porta dello stesso host; altrimenti ×1 | Si prende il fattore più alto, non il prodotto |
| criticità | da `asset_criticality`; senza un pattern, dalla criticità dell'host nella pagina Asset (pesata con `asset_meta_weights`); altrimenti `default_criticality` (1) | Vince il pattern più specifico, vedi sotto |

Il punteggio di un **asset** (l'host) è il punteggio più alto fra i suoi
finding più un decimo della somma degli altri:

```
punteggio(asset) = max + 0,1 × (somma - max)
```

Così un asset con un problema critico supera sempre uno con molti problemi
minori, ma a parità di problema principale pesa di più chi ne ha altri. La
gravità dell'asset viene dalle soglie (`thresholds`): ≥ 30 critical, ≥ 10
high, ≥ 4 medium, ≥ 1 low, altrimenti info. Con i pesi di default un finding
medium o high da solo dà un asset medium, un critical da solo high, un high
nel KEV o esposto su Internet high; per critical serve un critical sfruttato
ed esposto, o più problemi gravi insieme.

Tutti i valori sono arrotondati a due decimali. L'ordine di `prioritized` è:
punteggio decrescente, poi gravità, host, kind, key, asset.

**Asset e porte.** I finding di plugin diversi sullo stesso bersaglio si
ritrovano sotto lo stesso host: `https://web.example.com` e `web.example.com`
sono lo stesso asset. Un finding senza `port` ma con un asset URL prende la
porta dalla URL (esplicita, o 443/80 dallo schema): un `http-header` su
`https://web.example.com` incontra l'`open-port` `tcp/443` dello stesso host.

**Criticità.** `asset_criticality` mappa un asset o un glob (`*` qualunque
sequenza, `?` un carattere, maiuscole indifferenti) a un peso fra 0 e 100. Il
pattern si confronta sia con l'asset così com'è sia con il suo host; fra più
pattern che corrispondono vince quello con più caratteri letterali (il nome
esatto batte `10.0.0.*`), a parità il primo in ordine alfabetico. Un peso 0
azzera il punteggio dell'asset (per esempio un laboratorio).

**Criticità dalla pagina Asset.** Il plugin chiede all'host il contesto
`asset_meta` (vedi
[02-contract.md](../plugin-dev/02-contract.md#contesto-asset_meta)): riceve
proprietario, tag e criticità che l'operatore, o
[asset-meta-sync](asset-meta-sync.md) da una CMDB, ha dato agli host dei
finding in ingresso. Per un host **senza un pattern** in `asset_criticality`
la criticità vale `asset_meta_weights` (default low 0,5, medium 1, high 2,
critical 3) e `criticality_rule` diventa `asset_meta:<criticità>`; un host
senza criticità resta a `default_criticality`. La config vince sempre: un
pattern che corrisponde ha la precedenza sulla pagina Asset. Con
`use_asset_meta: false` il plugin ignora la pagina Asset. Fuori da un
workflow (`POST /api/plugins/execute`) il contesto non c'è e vale solo la
config.

**Esempio.** Con `asset_criticality: {"10.0.0.*": 2, "10.0.0.5": 3}`, una CVE
high in KEV con EPSS 0,5 sulla porta 22 aperta di 10.0.0.5:

```
high (7) × KEV ×2 × EPSS 0.5 ×1.5 × porta 22 aperta ×1.5 × criticità 3 (10.0.0.5) = 94.5
```

Questa riga è il campo `explanation` della voce in `prioritized`.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `asset_criticality` | oggetto | — | Asset o glob → peso (0–100), al massimo 500 voci |
| `default_criticality` | numero | 1 | Peso degli asset senza voce e senza criticità nella pagina Asset (0–100) |
| `use_asset_meta` | booleano | true | Usa la criticità della pagina Asset per gli host senza un pattern |
| `asset_meta_weights` | oggetto | low 0,5, medium 1, high 2, critical 3 | Criticità della pagina Asset → peso (0–100); solo le quattro criticità |
| `severity_weights` | oggetto | vedi sopra | Gravità → peso (0–100) |
| `kev_factor` | numero | 2 | 1–10 |
| `exploit_factor` | numero | 1,5 | 1–10. Per le CVE con exploit pubblico che non sono nel KEV |
| `exposure_open_port` | numero | 1,5 | 1–10 |
| `exposure_internet` | numero | 2 | 1–10 |
| `thresholds` | oggetto | low 1, medium 4, high 10, critical 30 | Soglie del punteggio d'asset; devono crescere da low a critical |
| `expected_inputs` | intero | 1 | Ingressi che devono arrivare perché il nodo emetta `findings` (0–3) |
| `top` | intero | 1000 | Righe di `prioritized` (1–10000) |

Campi sconosciuti e valori fuori dai limiti vengono rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `findings` | `findings` | Finding da valutare (obbligatorio) |
| ingresso `findings_b`, `findings_c` | `findings` | Altri rami, senza bisogno di `merge` |
| uscita `prioritized` | `prioritized` | I finding (con `fingerprint`) in ordine di punteggio, con `rank`, `score`, `factors` (`severity_weight`, `kev`, `exploit_public`, `epss`, `exploitability`, `exposure`, `exposure_reason`, `criticality`, `criticality_rule`) ed `explanation` |
| uscita `assets` | `riskassets` | Una riga per host: `asset`, `score`, `severity`, `findings`, `criticality`, `top_kind`, `top_key`, `top_score`, `owner` (dalla pagina Asset, vuoto se non c'è) |
| uscita `findings` | `findings` | Un finding `risk` per asset |

Ogni ingresso accetta una lista di finding, la lista di liste di `collect` o
l'oggetto di `merge`. I doppioni si tolgono con la regola dell'host (a parità
di impronta vince la gravità più alta). I finding `risk` in ingresso (di un
altro `risk-score`) vengono ignorati, come i `root-cause` di
[llm-root-cause](llm-root-cause.md) e i `risk-quant` di
[fair-quant](fair-quant.md), che sono lo stesso rischio in valuta.

La UI è una tabella delle prime 100 voci: `score`, `severity`, `asset`,
`kind`, `key`, `explanation`.

## Finding

Kind `risk`, Asset l'host, Key `asset-score`: uno per asset che ha almeno un
finding in ingresso.

| Campo | Contenuto |
|---|---|
| `severity` | Dalle soglie sul punteggio d'asset |
| `title` | `Rischio <gravità> per <host>`: il punteggio non c'è, così un'oscillazione di un decimale non produce un evento "cambiato" |
| `detail` | Punteggio, numero di finding e il finding più rilevante con la sua spiegazione |
| `evidence` | `score`, `findings`, `top` (le 5 voci più alte con `fingerprint`, `kind`, `key`, `severity`, `score`), `criticality`, `criticality_rule`, `thresholds` |

**Proprietà.** Il nodo emette solo i propri finding `risk`: i finding a monte
non vengono riemessi e restano di chi li ha prodotti. Un finding `risk` si
risolve quando l'asset non ha più finding in ingresso.

**Quando l'uscita `findings` non c'è.** Se arrivano meno ingressi di
`expected_inputs`, o se in ingresso ci sono più di 10000 finding, il nodo
emette `prioritized` e `assets` ma non `findings`, e lo dice in
`status.warning`: senza un ramo a monte i punteggi sarebbero più bassi del
vero, e i finding `risk` cambierebbero o si risolverebbero senza motivo. Con
un solo ramo collegato `expected_inputs` può restare 1: se quel ramo non
spara, il nodo non parte.

## Esempi di workflow

Porte aperte e CVE di un host, punteggio, piano di rimedio, notifica:

```
nmap-scan ──findings──────────────────────────▶ risk-score.findings   (expected_inputs: 2)
    └──result──▶ cve-lookup ──findings─────────▶ risk-score.findings_b
risk-score ──prioritized──▶ remediation-advisor ──report──▶ notify
```

`prioritized` contiene finding completi: `remediation-advisor` lo legge come
una lista di finding (i campi in più vengono ignorati) e ordina le azioni per
impatto e sforzo. In alternativa si collega a `remediation-advisor` la stessa
uscita `findings` degli scanner.

Molti host da un CSV, con criticità per asset:

```
csv ──▶ nmap-scan ──findings──▶ collect ──out──▶ risk-score ──assets──▶ template ──▶ notify
        config risk-score: {"asset_criticality": {"*.prod.example.com": 3, "10.0.9.*": 0}}
```

Con gli arricchitori a monte (`kev-check`, `epss-score`, `exploit-intel`),
che mettono `evidence.kev`, `evidence.epss` ed `evidence.exploit_public` sulle
CVE:
`cve-lookup ──findings──▶ kev-check ──findings──▶ exploit-intel ──findings──▶ risk-score`.
Una CVE high con un modulo Metasploit, fuori dal KEV, su una porta aperta:

```
high (7) × exploit pubblico ×1.5 × porta 80 aperta ×1.5 = 15.75
```

## Limiti

- La formula usa solo ciò che sta nei finding: un servizio esposto su
  Internet che nessun plugin riporta come `internet-exposure` conta come
  "porta aperta" (o per niente, senza `open-port`).
- `internet-exposure` lo emette [shodan-host](shodan-host.md), un finding
  per porta che Shodan vede aperta (key `tcp/443`): per avere il fattore
  ×`exposure_internet` si collega la sua uscita `findings` a `findings_b` (o
  `findings_c`). Senza shodan-host, o senza la sua chiave API, l'esposizione
  arriva solo da `open-port`.
- La criticità viene dalla config (`asset_criticality`), non dalla pagina
  Asset della console: i metadati degli host non arrivano ai plugin.
- Il punteggio è relativo: serve a ordinare, non è una probabilità né un
  valore CVSS.

## Vedi anche

[kev-check](kev-check.md), [epss-score](epss-score.md) ed
[exploit-intel](exploit-intel.md) per i dati di sfruttamento, [remediation-advisor](remediation-advisor.md) per il piano,
[finding-correlate](finding-correlate.md) per le issue prima del punteggio,
[finding-filter](finding-filter.md) per le eccezioni.
