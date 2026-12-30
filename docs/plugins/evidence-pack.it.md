# evidence-pack

Categoria `transform`, nodo integrato nell'host: ID `evidence-pack@builtin`
(`services/evidencepack`). Non è un plugin installabile né un binario:
compare nell'elenco dei plugin come [findings-report](findings-report.md) e
gira nel processo dell'host, perché legge dal database lo storico dei
finding, i rischi accettati, la politica SLA, i run e l'inventario, e firma
il pacchetto con una chiave che non esce dall'host.

## Cosa fa

Compone il **pacchetto di evidenze per un audit** di uno di quattro
framework, come archivio ZIP:

| File | Contenuto |
|---|---|
| `LEGGIMI.txt` | Framework, periodo, perimetro, avvertenza e istruzioni di verifica |
| `sintesi.pdf` | Sintesi per chi conduce l'audit: KPI del periodo, aderenza SLA per gravità, tabella dei controlli, SHA-256 dei file (Noto Sans, come i report) |
| `controlli.csv` | Ogni controllo del framework con stato, finding, asset, gravità massima e **fonte** dello stato |
| `finding-aperti.csv` | I finding aperti alla generazione, con scadenza SLA, triage, owner e un estratto dell'evidenza |
| `storico-risolti.csv` | I finding risolti nel periodo, con `first_seen`, `resolved_at` e scadenza |
| `rischi-accettati.csv` | I rischi accettati ancora aperti, con motivo, scadenza, chi li ha accettati e quando |
| `aderenza-sla.csv` | Per gravità: giorni della politica, aperti, aperti in ritardo, risolti nel periodo, risolti entro la scadenza, percentuale |
| `run.csv` | Per workflow: run del periodo, riusciti, falliti, ultimo run |
| `copertura.csv` | Gli host dell'inventario (pagina Asset) con l'ultimo finding visto nel periodo, e gli host visti fuori inventario |
| `manifest.json` | Formato `checkmate-evidence-pack/1`: framework, periodo, perimetro, SHA-256 e dimensione di ogni file, ID della chiave |
| `manifest.sig` | Firma **ed25519** di `manifest.json` (64 byte grezzi) |

I framework sono ISO/IEC 27001:2022 (Allegato A), NIS2 (art. 21(2)), DORA
(Regolamento UE 2022/2554, art. 8-10 e 24-25) e PCI DSS v4.0.1. I titoli dei
controlli sono riassunti scritti qui in italiano, non il testo delle norme.

### Da dove viene lo stato di un controllo

- **Controlli legati ai finding** (la maggior parte): dalla mappatura
  indicativa di [compliance-map](compliance-map.md). Se l'ingresso
  `compliance` porta il report di compliance-map del run, lo stato viene da
  lì (fonte «compliance-map (run corrente)»). Altrimenti dai finding
  `compliance` aperti nello storico del perimetro (fonte «storico»). Se
  nessuno dei due c'è, i controlli restano «non valutato» e il pacchetto lo
  dice. Stati: `in discussione` (con conteggi), `nessun finding aperto
  mappato`, `non valutato`.
- **Controlli di attività** (NIS2 21(2)(f), DORA 24(1) e 25(1), PCI 11.3.1 e
  11.3.2): dai run del periodo. Con almeno un run riuscito lo stato è
  «evidenza: N run riusciti su M»; senza, il controllo è in discussione.
- **DORA 24(5)** (correzione dei problemi emersi dai test): dall'aderenza SLA
  e dagli aperti in ritardo.

compliance-map ha ora anche il framework `dora` (art. 8-10), con una voce
per ogni kind della mappatura: un kind nuovo dovrebbe aggiungere la sua.

### Aderenza SLA

Sui finding risolti nel periodo con una scadenza (la politica di
Impostazioni → Scadenze SLA), la quota risolta entro `due_at`. I kind
derivati (`compliance`, `risk`, `correlation`, `sla-breach`, `root-cause`,
`attack-path`, `ssvc`, `risk-quant`, `fp-candidate`, `ioc-match`) non
contano: i
finding che riassumono sono già contati. Gli aperti in ritardo escludono i
rischi accettati e i falsi positivi, come nella console.

Il nodo è una **vista**: non emette l'uscita `findings`, quindi non apre,
non risolve e non diventa proprietario di nessun finding (vedi
[I finding](../plugin-dev/03-findings.md#i-quattro-modelli)).

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `framework` | stringa | — | **Obbligatorio**: `iso27001`, `nis2`, `dora` o `pci` |
| `period_days` | intero | 90 | 1–366. Storico, run, aderenza SLA e copertura degli ultimi N giorni |
| `title` | stringa | `Pacchetto di evidenze <framework>` | Al massimo 150 caratteri, su una riga |
| `workflow_ids` | lista di interi | — | Perimetro: solo i finding e i run di questi workflow (al massimo 100) |
| `tag` | stringa | — | Perimetro: solo gli host con questo tag (pagina Asset). Vale per finding e inventario, non per i run |
| `max_findings` | intero | 5000 | 1–20000. Righe di ciascun CSV dei finding; i totali contano tutto |
| `evidence_bytes` | intero | 2048 | 0–2048. L'evidenza di un finding nei CSV si tronca qui («…[troncata]»); 0 la toglie |
| `max_attachment_bytes` | intero | 5242880 | 1024–10485760 (10 MiB, il tetto di notify). Oltre, lo ZIP non viene emesso |

Campi sconosciuti e valori fuori scala vengono rifiutati, non ridotti. La
config si verifica quando si salva il workflow.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| `compliance` (ingresso, facoltativo) | `report` | La porta `report` di compliance-map. Un dato che non è quel report viene ignorato con un avviso |
| `attachment` | `attachment` | `filename` (`evidence-pack-<framework>-AAAA-MM-GG.zip`), `content_type` `application/zip`, `base64`, `size`. **Assente** oltre `max_attachment_bytes` |
| `report` | `report` | Riepilogo Markdown: controlli in discussione, aperti, nuovi e risolti, aderenza SLA, ritardi, rischi accettati, run, copertura, SHA-256 del manifest, avvisi |
| `result` | `evidencesummary` | `framework`, `framework_name`, `period_from`, `period_to`, `controls`, `controls_in_question`, `open_findings`, `resolved_in_period`, `accepted_risks`, `new_events`, `resolved_events`, `runs`, `inventory_hosts`, `inventory_hosts_seen`, `hosts_outside_inventory`, `sla_adherence_percent`, `manifest_sha256`, `key_id`, `filename`, `zip_bytes`, `attachment`, `partial`, `warning` |

### Verificare un pacchetto

```sh
curl -s -H "Authorization: Bearer $TOKEN" https://checkmate.example/api/evidence-pack/public-key \
  | jq -r .pem > chiave.pem          # key_id deve essere quello di manifest.json
openssl pkeyutl -verify -pubin -inkey chiave.pem -rawin -in manifest.json -sigfile manifest.sig
jq -r '.files[] | "\(.sha256)  \(.name)"' manifest.json | sha256sum -c
```

`GET /api/evidence-pack/public-key` risponde `algorithm`, `key_id` (i primi
16 caratteri esadecimali dello SHA-256 della chiave), `pem` e `base64`.

## Esempi

### Pacchetto NIS2 trimestrale al CISO

```json
{"framework": "nis2", "period_days": 90}
```

Trigger `0 7 1 1,4,7,10 *`. `attachment → attachment` e `report → alert`
verso [notify](notify.md) con `channel: email`.

```
evidence-pack ──attachment─▶ notify (channel: email, to: ciso@…)
              └─report─────▶ (ingresso alert: il corpo dell'email)
```

### DORA con la mappatura del run corrente

```json
{"framework": "dora", "period_days": 90, "title": "Evidenze DORA, resilienza operativa"}
```

```
nmap-scan ─findings─▶ compliance-map(frameworks: [dora]) ─report─▶ evidence-pack ─attachment─▶ notify
tls-check ─findings─▶ ┘
```

### PCI DSS solo sugli host del CDE

```json
{"framework": "pci", "period_days": 92, "tag": "pci", "evidence_bytes": 1024}
```

## Limiti

- È un **supporto all'audit, non una certificazione**: lo dicono ogni file,
  il PDF e il riepilogo. La mappatura dei finding sui controlli è indicativa
  e un controllo «senza finding» non è un controllo soddisfatto: lo scanner
  vede solo ciò che scansiona.
- I conteggi leggono al massimo 50000 finding del perimetro e 300000 run;
  oltre, `result.partial` è vero e il pacchetto lo dice.
- Con `tag` i finding `compliance` con granularità `control` (asset
  `workflow`, senza host) escono dal perimetro: per lo stato dallo storico
  serve compliance-map con `granularity: asset`, o l'ingresso `compliance`.
- La copertura considera visto un host con almeno un finding (anche `info`)
  nel periodo: un host scansionato senza alcun finding risulta non visto.
- La chiave di firma **deriva dalla chiave dei segreti** (`CHECKMATE_SECRET_KEY`
  o `secret.key`): se questa cambia, cambia anche la chiave dei pacchetti.
  Conservate la chiave pubblica (e il suo `key_id`) con i pacchetti
  archiviati.
- L'uscita del nodo è salvata nello storico dei run: uno ZIP da 5 MiB pesa
  circa 7 MiB nel database per run. È un nodo trimestrale.

## Sicurezza

- La chiave ed25519 è **dedicata**: seme = `ChiaveDerivata("evidence-pack/ed25519")`
  (HMAC-SHA256 della chiave dei segreti), separata dalla chiave dei link di
  approvazione e dalle chiavi che firmano i plugin (`plugins/keys`). La
  chiave privata non entra nel pacchetto, nelle uscite, nei log o nelle
  risposte dell'API; gli errori del cifratore non arrivano al run.
- Titoli, asset ed evidenze vengono da ciò che è stato scansionato: nei CSV
  le celle che iniziano con `= + - @` sono neutralizzate (apice davanti),
  nel PDF il testo è solo testo. L'evidenza è troncata a 2 KiB per finding.
- L'ingresso `compliance` è un dato non fidato: si leggono al massimo 500
  controlli, identificativi e titoli ripuliti e troncati.
- I destinatari del pacchetto sono quelli della config di notify: decideteli
  e salvateli con un account amministrativo, e limitate chi può modificare
  il workflow. Il pacchetto contiene l'elenco dei finding aperti del
  perimetro: trattatelo come un documento riservato.
- Niente rete: il nodo legge solo il database dell'host.

## Plugin collegati

- [compliance-map](compliance-map.md): la mappatura dei finding sui
  controlli, anche DORA; il suo `report` entra nell'ingresso `compliance`.
- [notify](notify.md): manda lo ZIP per email (`application/zip` ammesso
  sull'ingresso `attachment`).
- [findings-report](findings-report.md) ed [exec-brief](exec-brief.md): i
  report periodici dello stato dei finding, senza firma.
- [sla-breaches](sla-breaches.md): i finding in ritardo, uno per uno.
