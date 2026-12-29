# exposure-graph

Categoria `transform`, nodo integrato nell'host: ID `exposure-graph@builtin`
(`services/exposuregraph`). Non è un plugin installabile né un binario: gira
nel processo dell'host, come [sla-breaches](sla-breaches.md), perché legge
dal database i finding aperti di tutti i workflow, il loro triage, i
metadati degli host (pagina Asset) e le relazioni materializzate dei run,
che un plugin isolato non vede. Assorbe `cloud-attack-path`: la stessa
ricerca vale per gli host degli scanner e per le entità degli inventari
cloud e Kubernetes.

## Cosa fa

Compone un **grafo di esposizione** e ci cerca i **percorsi d'attacco
dall'internet ai crown jewel**:

- i **nodi** sono gli host dei finding, le entità delle
  [relazioni](../plugin-dev/03-findings.md#relazioni) (servizi, workload,
  immagini, identità, ruoli, bucket...), le zone di rete della config e
  l'origine, `internet`;
- i **finding** non sono nodi: sono le **debolezze** dell'entità a cui
  appartengono. Un finding aperto, non soppresso dal triage, da
  `pivot_severity` in su (default `high`) rende compromettibile l'host del
  suo asset (porta compresa) o l'entità che lo indica con un arco
  `has-finding`. Un workload eredita le debolezze dell'immagine che esegue
  (arco `runs`). I kind derivati (`risk`, `correlation`, `compliance`,
  `sla-breach`, `root-cause`, `ssvc`, `risk-quant`, `fp-candidate`,
  `ioc-match` e lo stesso `attack-path`) non contano;
- gli **archi** sono di due classi. Di **raggiungibilità** (`exposes`,
  `routes-to`, e da una zona ai suoi host): chi è su un capo arriva
  all'altro. Di **controllo** (`runs-on`, `can-assume`, `can-access`,
  `member-of` verso il gruppo e ogni tipo che il nodo non conosce): si
  attraversano solo da un'entità già compromessa;
- un'entità è **compromessa** se ha una debolezza oppure se è stata raggiunta
  con un arco di controllo: chi controlla un workload ne ha l'identità, chi
  ha l'identità assume i ruoli che può assumere.

Un **percorso** va da un entry point a un bersaglio, in al massimo
`max_depth` archi, e arriva a compromettere il bersaglio. Per ogni coppia
entry point → bersaglio il nodo tiene il percorso più corto (a parità, quello
con le impronte più basse: lo stesso a ogni run) ed emette un finding
`attack-path`.

**Entry point** sono le entità raggiungibili dall'internet:

- gli host con un finding aperto di `entry_kinds` (default
  `internet-exposure` di shodan-host, `shadow-asset` di surface-scope,
  `edge-exposure` di edge-shield, `cloud-exposure` di cloud-inventory);
- gli host con un tag di `entry_tags` (default `internet-facing`);
- gli host che sono un **IP pubblico** (`public_ips_are_entries`, default
  vero: non privato, loopback, link-local o CGNAT; un nome non conta, il
  nodo non risolve il DNS);
- le entità con un arco **da internet** (`findingkit.DaInternet`, o un capo di
  tipo `internet`): un load balancer pubblico, un security group aperto a
  `0.0.0.0/0`, un bucket pubblico;
- gli host e le entità di `entry_hosts`.

**Bersagli** (crown jewel) sono:

- gli host con criticità da `target_criticality` in su (default `critical`,
  pagina Asset), o con un tag di `target_tags` (default `crown-jewel`);
- le entità dei tipi di `target_kinds` (`bucket`, `secret`, `role`,
  `workload`, `operation`...);
- gli host e le entità di `target_hosts`.

Senza relazioni il grafo ha solo gli host, e i percorsi sono i crown jewel
**esposti direttamente** con una debolezza; le **zone** della config
aggiungono il movimento laterale dentro un segmento piatto (da un host
compromesso agli altri host della stessa zona). Gli archi fra host,
workload e identità vengono dalle relazioni: quelle del run (ingresso
`relations`) e quelle **materializzate**, che l'host salva a fine run per
ogni nodo che emette la porta `relations` (tabella `relations`, una
fotografia per nodo: un run riuscito del nodo sostituisce le sue, uno
saltato o fallito le lascia). Così un workflow con l'inventario Kubernetes
e uno con gli scanner si uniscono nello stesso grafo.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `source` | stringa | `both` | `history`: finding aperti e relazioni materializzate dal database; `run`: solo gli ingressi `findings` e `relations`; `both`: entrambi |
| `workflow_ids` | lista di interi | tutti | Perimetro dello storico (finding e relazioni). Solo con `history` o `both`; al massimo 100 |
| `max_depth` | intero | 4 | 1–6 archi fra entry point e bersaglio |
| `max_paths` | intero | 100 | 1–1000. Oltre, il nodo non emette `findings` |
| `max_findings` | intero | 20000 | 1–50000 finding aperti letti dallo storico. Oltre, il nodo non emette `findings` |
| `pivot_severity` | stringa | `high` | `low`, `medium`, `high`, `critical`: da quale gravità un finding è una debolezza |
| `entry_kinds` | lista | vedi sopra | Kind in kebab-case che rendono un host un entry point. `[]` = nessuno |
| `entry_tags` | lista | `internet-facing` | Tag degli host esposti. `[]` = nessuno |
| `entry_hosts` | lista | — | Host (o asset con schema, ridotto all'host) o etichette di entità |
| `public_ips_are_entries` | booleano | vero | Gli IP pubblici sono entry point |
| `target_criticality` | stringa | `critical` | Criticità minima dei crown jewel; `none` = nessuno per criticità |
| `target_tags` | lista | `crown-jewel` | Tag dei crown jewel. `[]` = nessuno |
| `target_hosts` | lista | — | Host o etichette di entità sempre bersaglio |
| `target_kinds` | lista | — | Tipi di entità sempre bersaglio (non `internet`) |
| `zones` | JSON (textarea) | — | Lista di `{name, cidrs}`: al massimo 50 zone da 1–50 CIDR, nomi distinti |
| `expected_inputs` | intero | 0 | 0–2, con `run` o `both`: sotto questo numero di ingressi arrivati il nodo non emette `findings` |
| `timeout_seconds` | intero | 30 | 1–120. Oltre, la ricerca si ferma e il nodo non emette `findings` |

Le liste hanno al massimo 200 valori. I valori fuori scala vengono rifiutati,
non ridotti; i campi sconosciuti pure, anche dentro `zones`. La config si
verifica quando si salva il workflow.

## Ingressi e uscite

Senza ingressi il nodo è una sorgente, da far partire con un trigger cron
(`source: history`). Gli ingressi sono facoltativi:

| Porta | Tipo | Contenuto |
|---|---|---|
| `findings` (ingresso) | `findings` | I finding del run corrente (nelle forme di collect e merge). Con `source: run` un falso positivo o un rischio accettato nello storico resta escluso |
| `relations` (ingresso) | `relations` | Le relazioni del run corrente: api-surface, gli inventari cloud e Kubernetes |
| `findings` | `findings` | Un finding `attack-path` per percorso, dal più grave. Lista vuota se non ce ne sono. **Assente** se un tetto è superato, un ingresso atteso manca o la ricerca va oltre il tempo |
| `graph` | `graph` | Il sottografo dei percorsi (`nodes`, `edges`, `truncated`); senza percorsi, l'internet e i suoi vicini |
| `paths` | `issues` | Un elemento per percorso: `fingerprint`, `asset`, `key`, `severity`, `title`, `entry`, `target`, `hops`, `length`, `members` |
| `result` | `exposuresummary` | `nodes`, `edges`, `nodes_by_kind`, `entry_points`, `targets`, `paths`, `by_severity`, `truncated`, `timed_out`, `findings_emitted`, `sources` (conteggi per sorgente), `warnings` |

La console disegna il grafo (UI `graph`, al massimo 500 nodi e 2000 archi).

## Finding

- `kind`: `attack-path`
- `asset`: l'host del bersaglio; per un'entità senza host la sua etichetta
  (`backups`, `prod/deployment/api`)
- `key`: `<impronta dell'entry point>/<impronta del bersaglio>`, le impronte
  delle entità (`findingkit.ImprontaEntita`); uguali se il crown jewel è esso
  stesso esposto
- `severity`: la più alta delle debolezze usate dal percorso (`high` se il
  bersaglio si raggiunge con un arco di controllo dall'internet senza
  debolezze), un livello in più se il bersaglio ha criticità `critical`
- `title`: `Percorso d'attacco dall'internet a <bersaglio> via <entry point>`,
  oppure `Crown jewel <bersaglio> esposto all'internet con debolezze`
- `detail`: la catena dei passi, le debolezze usate, perché l'entry point è
  tale e perché il bersaglio lo è
- `evidence`: `entry` e `target` (impronta, etichetta, tipo, host, motivo; la
  criticità del bersaglio), `hops` (la lista dei passi, dall'internet:
  `from`, `from_label`, `to`, `to_label`, `type`), `length` (gli archi dopo
  l'internet), `members` (le impronte delle debolezze usate, al massimo 20),
  `weaknesses` (le stesse con asset, kind, key, gravità e titolo)
- `owner`, `tags`, `criticality`: i metadati dell'host del bersaglio, per
  instradare a valle come con [sla-breaches](sla-breaches.md); l'ingest li
  ignora

Il titolo dipende solo dai due capi: un percorso intermedio diverso fra un
run e l'altro cambia dettaglio ed evidence, non il finding. Un percorso che
attraversa un altro entry point (arrivandoci non più forte di come ci si
arriva dall'internet) lascia il posto a quello che parte da lì.

È un kind derivato ([03-findings](../plugin-dev/03-findings.md#i-quattro-modelli)):
il nodo non riemette i finding da cui parte, che restano dello scanner. Il
percorso nasce al primo run che lo trova e si risolve al primo run riuscito
in cui non c'è più: la debolezza è corretta o segnata nel triage, l'host non
è più esposto, la relazione è sparita. Quando non ha visto tutto (un tetto,
un ingresso atteso mancante, il tempo) il nodo non emette `findings`, così i
percorsi già aperti restano aperti, e lo dice in `result.warnings`.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Un ticket per ogni percorso verso i crown jewel

```json
{"source": "history", "target_criticality": "high", "max_paths": 200}
```

Con un trigger cron ogni notte il nodo ricostruisce il grafo dallo storico di
tutti i workflow e dalle relazioni materializzate. Bersagli sono gli host con
criticità high o critical. [finding-filter](finding-filter.md) tiene i
percorsi critical e [jira-ticket](jira-ticket.md) apre un issue per percorso,
senza doppioni: la key resta la stessa finché il percorso esiste.

```
exposure-graph ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

### Operazioni API senza autenticazione raggiungibili dall'internet

```json
{"source": "both", "pivot_severity": "medium", "target_kinds": ["operation"], "expected_inputs": 2, "max_depth": 3}
```

[api-surface](api-surface.md) emette i finding `api-exposure` e le relazioni
sito → API → operazioni; collegate le sue porte `findings` e `relations` ai
due ingressi del nodo. I percorsi vanno da un sito esposto alle operazioni
senza autenticazione; [notify](notify.md) li manda su Slack.

```
api-surface ──findings, relations──▶ exposure-graph ──findings──▶ notify
```

### Movimento laterale nella DMZ, spiegato da un LLM

```json
{"source": "history", "pivot_severity": "high", "zones": "[{\"name\":\"dmz\",\"cidrs\":[\"10.10.0.0/24\"]}]", "target_tags": ["crown-jewel"]}
```

Gli host pubblici della DMZ con debolezze high raggiungono gli altri host
della stessa zona: i percorsi verso gli host con tag `crown-jewel` passano a
[llm-triage](llm-triage.md), che li spiega, e [notify](notify.md) li manda per
email.

```
exposure-graph ──findings──▶ llm-triage ──▶ notify (channel: email)
```

### Dal cluster alla CVE sfruttata (R5)

Con l'inventario Kubernetes (k8s-audit, che esporta `relations`), le CVE
delle immagini ([container-scan](container-scan.md), [kev-check](kev-check.md))
e `target_kinds: ["workload", "secret"]`, il nodo risponde alla domanda "in
produzione girano immagini con CVE KEV dietro un LoadBalancer pubblico?":
il percorso è internet → service → workload, e il workload eredita le CVE
dell'immagine che esegue.

## Limiti

- Il modello è volutamente semplice e fisso: una debolezza da
  `pivot_severity` in su vale come compromissione, senza valutare se
  l'exploit dà davvero il controllo, né la direzione dei flussi di rete
  oltre quella degli archi. È un indicatore di priorità, non una prova di
  sfruttabilità.
- Senza relazioni né zone non c'è movimento laterale fra host: i percorsi
  sono solo i crown jewel esposti direttamente.
- Gli entry point dipendono dai segnali disponibili: un host dietro NAT con
  un nome DNS e senza tag `internet-facing` non è un entry point. Gli IP
  pubblici scansionati dall'interno contano comunque come esposti
  (`public_ips_are_entries: false` per evitarlo).
- `max_depth` è al massimo 6: percorsi più lunghi non si trovano.
- Le relazioni materializzate sono la fotografia dell'ultimo run riuscito di
  ogni nodo: un inventario che non gira da mesi porta archi vecchi. Si
  tolgono cancellando il nodo o il workflow.
- Il grafo disegnato è il sottografo dei percorsi, tagliato a 500 nodi e
  2000 archi; i dati completi sono nelle porte `paths` e `findings`.

## Sicurezza

- Legge soltanto: non modifica finding, triage, metadati o workflow, e non
  fa traffico di rete.
- Vede i finding e le relazioni di tutti i workflow (o di `workflow_ids`):
  chi può creare un workflow con questo nodo può far uscire, con notify,
  asset, titoli e relazioni dell'intera console. È lo stesso accesso che quel
  ruolo ha già dalla pagina Finding: l'host non ha permessi per workflow.
  Per limitare quello che esce, restringere `workflow_ids`.
- Le relazioni arrivano da plugin anche di terzi: impronte, tipi ed etichette
  sono validati (`findingkit.Relazione.Valida`) all'ingresso e di nuovo alla
  lettura dal database; le etichette sono ripulite dai caratteri di
  controllo e accorciate. Gli attributi non entrano nei finding.
- L'esplosione combinatoria è limitata: una visita in ampiezza per entry
  point con `max_depth` ≤ 6, al più un percorso per coppia, `max_paths`,
  `max_findings`, 20000 relazioni materializzate più 20000 del run e
  `timeout_seconds`.
- Gli errori del database restano nel log dell'host: al run arriva solo che
  la lettura è fallita.

## Plugin collegati

- [shodan-host](shodan-host.md), [surface-scope](surface-scope.md),
  [edge-shield](edge-shield.md), [cloud-inventory](cloud-inventory.md):
  i finding che rendono un host un entry point.
- [api-surface](api-surface.md): relazioni sito → API → operazioni. Gli
  inventari Kubernetes e cloud della roadmap (k8s-audit, cspm-check) emettono
  le relazioni fra workload, nodi, identità e risorse.
- [asset-meta-sync](asset-meta-sync.md), [cmdb-import](cmdb-import.md):
  criticità e tag degli host, cioè i crown jewel.
- [finding-filter](finding-filter.md), [jira-ticket](jira-ticket.md),
  [notify](notify.md), [llm-triage](llm-triage.md): consegna e spiegazione dei
  percorsi.
- [finding-correlate](finding-correlate.md), [risk-score](risk-score.md):
  correlazioni e priorità per host del run corrente, complementari ai
  percorsi fra host diversi.
