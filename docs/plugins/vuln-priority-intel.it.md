# vuln-priority-intel

Categoria `transform`, binario `vuln-priority-intel` (`plugins/vulnpriority`),
runtime subprocess. Non richiede comandi di sistema: serve l'accesso HTTPS a
`raw.githubusercontent.com` (CISA Vulnrichment), a `www.cisa.gov` (catalogo
KEV) e, se si usa VulnCheck KEV, ad `api.vulncheck.com` e allo storage da cui
VulnCheck serve il backup.

## Cosa fa

Decide la **priorità** delle CVE trovate a monte con l'albero
[SSVC](https://www.cisa.gov/ssvc) della CISA, per asset: **Track**,
**Track\***, **Attend** o **Act**. È ciò che manca fra "questa CVE c'è" e
"chi deve intervenire, e quando".

L'albero ha quattro punti di decisione:

| Punto | Valori | Fonte |
|---|---|---|
| Exploitation | `none`, `poc`, `active` | ADP della CISA in [Vulnrichment](https://github.com/cisagov/vulnrichment); diventa `active` se la CVE è nel catalogo **CISA KEV** o in **VulnCheck KEV** |
| Automatable | `yes`, `no` | ADP della CISA |
| Technical Impact | `partial`, `total` | ADP della CISA |
| Mission & Well-being | `low`, `medium`, `high` | l'asset: `asset_mission`, la criticità della pagina Asset, oppure `mission_impact` |

La tabella delle 36 combinazioni è quella del *CISA SSVC Guide*
(novembre 2022), la stessa dell'albero "CISA Coordinator" di certcc/SSVC.
Una CVE che la CISA non ha arricchito (nessun ADP, o ADP senza la metrica
SSVC) ha decisione **`none`**: senza Automatable e Technical Impact l'albero
non si applica, e il plugin non li inventa.

Per ogni CVE il plugin dice anche se è usata in **campagne ransomware**
(`knownRansomwareCampaignUse: Known` in uno dei due KEV): è
`evidence.ransomware`, il punto in cui confluisce l'idea `ransomware-cve`
della roadmap.

Quali finding guarda: quelli da cui `enrich.CVEsDi` ricava una CVE
(`cve`, `package-vuln` con la CVE in fondo alla key, `scanner-vuln` e
`vendor-advisory` con `evidence.cves`). Un finding con più CVE entra in
ognuna. I finding `ssvc` in ingresso, propri o di un altro nodo, si
ignorano.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `min_decision` | `track` \| `track*` \| `attend` \| `act` | `attend` | Decisione minima per emettere un finding `ssvc`. Sotto soglia la CVE resta nella tabella `decisions` |
| `mission_impact` | `low` \| `medium` \| `high` | `medium` | Mission & Well-being degli asset senza pattern né criticità |
| `asset_mission` | oggetto o stringa | — | `"*.prod.example.com=high, 10.20.*=low"`, al massimo 200 pattern (glob su asset o host, senza maiuscole). Vince il più specifico |
| `use_asset_meta` | booleano | true | Usa la criticità della pagina Asset (contesto `asset_meta`): `critical` e `high` diventano `high`, `medium` `medium`, `low` `low` |
| `use_cisa_kev` | booleano | true | Usa il catalogo CISA KEV |
| `vulncheck_token_env` | stringa | — | **Nome** della variabile d'ambiente con il token VulnCheck (da elencare in `PLUGIN_ENV_ALLOW`). Attiva VulnCheck KEV |
| `expected_inputs` | intero | 1 | 0–3. Sotto questo numero di ingressi arrivati il nodo non emette `findings` |
| `max_cves` | intero | 500 | 1–5000. CVE distinte valutabili in un'esecuzione; oltre, il controllo non è completo |
| `cache_ttl_minutes` | intero | 1440 | 1–2880. Validità della cache dei record e dei cataloghi |
| `timeout_ms` | intero | 120000 | Massimo 120000 |

I campi sconosciuti e i valori fuori scala sono un errore. Una
`vulncheck_token_env` che nomina una variabile vuota fa fallire il nodo:
andare avanti senza VulnCheck cambierebbe le decisioni senza dirlo.

### Fonti e cache

- **Vulnrichment**: un record per CVE
  (`<anno>/<migliaia>xxx/CVE-….json`, al massimo 2 MiB), 6 download in
  parallelo, in cache per `cache_ttl_minutes` (fino a 50000 record). Un 404
  vuol dire "non arricchita" e non è un errore.
- **CISA KEV**: il catalogo intero (≤ 32 MiB), in cache; se
  l'aggiornamento fallisce si usa una copia di meno di 7 giorni, con un
  avviso.
- **VulnCheck KEV**: il **backup** giornaliero (`/v3/backup/vulncheck-kev`),
  non una richiesta per CVE. L'API risponde con una URL firmata a tempo verso
  un archivio zip: il plugin lo scarica **senza** il token (è un altro
  host), verifica lo `sha256` annunciato e legge il JSON (archivio ≤ 64 MiB,
  JSON espanso ≤ 256 MiB, 200000 voci). Stessa cache e stessa copia di
  riserva del KEV della CISA.

`VULN_PRIORITY_INTEL_VULNRICHMENT_URL`, `VULN_PRIORITY_INTEL_KEV_URL` e
`VULN_PRIORITY_INTEL_VULNCHECK_URL` sostituiscono le URL delle fonti.
Esistono per i test: non sono nella config del nodo, dove permetterebbero di
mandare le CVE e il token a un server qualunque.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| `findings` (ingresso) | `findings` | Obbligatoria: i finding con CVE (cve-lookup, osv-lookup, container-scan, nuclei-scan, shodan-host). Accetta anche liste di liste (`collect`) e l'oggetto di `merge` |
| `findings_b`, `findings_c` (ingresso) | `findings` | Altri rami, senza bisogno di `merge` (vedi `expected_inputs`) |
| `findings` | `findings` | I finding `ssvc` derivati sopra `min_decision`. Assente se una fonte non risponde, oltre `max_cves`, o con meno ingressi di `expected_inputs` |
| `decisions` | `prioritized` | Una riga per asset e CVE, dalla più urgente: `decision`, `severity`, `asset`, `cve`, `exploitation`, `exploitation_source`, `automatable`, `technical_impact`, `mission`, `mission_source`, `ransomware`, `cisa_kev`, `vulncheck_kev`, `members`, `emitted`, `fingerprint` |
| `matched` | `findings` | I finding d'origine delle CVE sopra soglia, con `evidence.ssvc`. L'host non la raccoglie |
| `unchecked` | `findings` | I finding in ingresso invariati, quando `findings` manca per una fonte giù o per `max_cves` |
| `summary` | `any` | `input`, `ports`, `discarded`, `without_cve`, `cves`, `assets_cves`, `sources` (stato di ogni fonte), `decisions` (conteggi), `without_adp`, `emitted`, `min_decision`, `source_ok`, `cisa_kev_version`, `attribution`, `warnings` |

La UI mostra la tabella di `decisions`.

## Finding

Un finding derivato per asset e CVE con decisione almeno `min_decision`:

| Campo | Valore |
|---|---|
| `kind` | `ssvc` |
| `asset` | l'asset dei finding d'origine |
| `key` | l'identificativo CVE, es. `CVE-2024-6387` |
| `severity` | Act `critical`, Attend `high`, Track\* `medium`, Track `low`; mai sotto la gravità più alta dei membri |
| `title` | `SSVC Act: CVE-2024-6387 su 10.0.0.5` |
| `port`, `protocol` | quelli del primo membro che ne ha |
| `evidence` | `decision`, `exploitation`, `exploitation_source` (`adp`, `cisa-kev`, `vulncheck-kev`), `adp_exploitation`, `automatable`, `technical_impact`, `mission_wellbeing`, `mission_source`, `ransomware`, `cisa_kev`, `vulncheck_kev`, `cves`, `ssvc_version`, `ssvc_timestamp`, `members` (impronte, al massimo 200), `member_count`, `attribution` se ha contribuito VulnCheck |
| `references` | la pagina SSVC della CISA, Vulnrichment, il catalogo KEV, VulnCheck KEV se usato |

È il primo dei [quattro modelli](../plugin-dev/03-findings.md#i-quattro-modelli):
kind derivato, i membri restano dello scanner. La key è la CVE e **non**
cambia con la decisione: quando la decisione cambia (la CISA aggiorna l'ADP,
la CVE entra nel KEV) cambia il titolo e il finding risulta "cambiato", non
risolto e riaperto. Quando la decisione scende sotto `min_decision`, o la
CVE sparisce dai membri, il finding `ssvc` si risolve.

Il plugin non abbassa mai una gravità: emette un kind suo, e la gravità del
finding `ssvc` non scende sotto quella dei membri. `kev-check`, `epss-score`
ed `exploit-intel` riconoscono il kind `ssvc` (la key è la CVE) e si
applicano anche a lui.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Priorità SSVC delle CVE trovate da nmap

```json
{}
```

```
nmap-scan ─result─▶ cve-lookup ─findings─▶ vuln-priority-intel ─findings─▶ finding-filter (min high) ─kept─▶ notify (pagerduty)
```

Ogni CVE di cve-lookup riceve la decisione SSVC per il suo host, con
Mission & Well-being `medium` o quella della pagina Asset. Solo Act e Attend
diventano finding `ssvc`: finding-filter li tiene da high in su e notify li
manda in reperibilità. La tabella `decisions` mostra anche le Track.

### Produzione a impatto alto, con VulnCheck KEV

```json
{"asset_mission": "*.prod.example.com=high, *.lab.example.com=low", "vulncheck_token_env": "VULNCHECK_TOKEN", "min_decision": "attend"}
```

```
nmap-scan ─▶ cve-lookup ─findings─▶ vuln-priority-intel ─findings─▶ risk-score ─▶ remediation-advisor
```

Gli host di produzione pesano di più, quelli di laboratorio meno. Con il
token di VulnCheck (account community gratuito, token in `VULNCHECK_TOKEN`,
elencata in `PLUGIN_ENV_ALLOW`) entrano anche le CVE sfruttate che la CISA
non ha ancora nel suo catalogo. Le condizioni d'uso di VulnCheck KEV
chiedono l'attribuzione: il plugin la scrive in `summary.attribution`, in
`evidence.attribution` e nel dettaglio di ogni finding a cui VulnCheck ha
contribuito ("Data: VulnCheck KEV").

### Dipendenze di un'applicazione: anche Track*

```json
{"min_decision": "track*", "expected_inputs": 2, "mission_impact": "high"}
```

```
lockfile-inventory ─packages─▶ osv-lookup ─findings────▶ vuln-priority-intel ─findings─▶ markdown-report
container-scan ─────────────────────────────findings_b─┘
```

Le vulnerabilità dei pacchetti con una CVE (osv-lookup dopo
[lockfile-inventory](lockfile-inventory.md), container-scan sull'immagine)
ricevono la decisione SSVC; con `min_decision: track*` anche quelle da
seguire da vicino diventano finding. Con `expected_inputs: 2`, se uno dei due
rami non arriva il nodo non emette `findings` e i finding `ssvc` restano
aperti.

## Limiti

- **ADP mancante, decisione `none`.** Vulnrichment copre soprattutto le CVE
  pubblicate dal 2024 e una parte delle precedenti. Per le altre resta
  `kev-check`, che segnala lo sfruttamento attivo senza l'albero.
- **Mission & Well-being è una stima** di chi configura il nodo o la pagina
  Asset: l'albero non sa nulla dell'impatto reale sull'organizzazione.
- **Track e Track\***: la CISA le distingue per la sorveglianza, non per
  l'urgenza. Il plugin le mappa su `low` e `medium` per comodità dei filtri.
- **La decisione può cambiare** da un run all'altro (nuovo ADP, CVE entrata
  nel KEV): è previsto, la key resta e cambia il titolo. Chi vuole un avviso
  solo sulle novità mette [finding-events](finding-events.md) a valle.
- Un record Vulnrichment si scarica per CVE: con `max_cves` alto il primo run
  fa molte richieste a GitHub; i successivi usano la cache del processo.

## Sicurezza

- Non contatta gli asset. A Vulnrichment arriva solo l'identificativo della
  CVE (nel percorso del file); ai KEV niente.
- Tutte le richieste passano da `netguard`. Le URL delle fonti non sono
  configurabili dal nodo.
- Il token VulnCheck si legge per nome di variabile d'ambiente, va solo
  all'API di VulnCheck (redirect verso altri host rifiutati) e mai alla URL
  firmata del backup. Né il token né la URL firmata compaiono in errori,
  avvisi o uscite.
- Il backup di VulnCheck si verifica con lo `sha256` annunciato e si legge
  con tetti all'archivio e al JSON espanso.
- I testi delle fonti che finiscono in evidence sono troncati.

## Plugin collegati

- [cve-lookup](cve-lookup.md), [osv-lookup](osv-lookup.md),
  [container-scan](container-scan.md), [nuclei-scan](nuclei-scan.md),
  [shodan-host](shodan-host.md): le sorgenti delle CVE.
- [kev-check](kev-check.md), [epss-score](epss-score.md),
  [exploit-intel](exploit-intel.md): arricchiscono anche i finding `ssvc`.
- [risk-score](risk-score.md), [remediation-advisor](remediation-advisor.md),
  [compliance-map](compliance-map.md): leggono i finding `ssvc` come gli
  altri.
- [finding-filter](finding-filter.md), [notify](notify.md): instradare Act e
  Attend.
- [lockfile-inventory](lockfile-inventory.md): le dipendenze delle
  applicazioni.
