# remediation-pr

Categoria `alert`, binario `remediation-pr` (`plugins/remediationpr`),
runtime subprocess, Go puro: nessuno strumento esterno.

Propone le correzioni come **pull request in bozza** su GitHub (anche
Enterprise Server) o **merge request in bozza** su GitLab. Non fa mai
merge: la PR la rivede e la unisce chi mantiene il repository.

Il nodo **non** emette un'uscita `findings`: l'host attribuisce i finding al
nodo che li emette, e un nodo che consegna non deve poterli risolvere. Il
finding si risolve quando lo scanner a monte non lo trova più, dopo il
merge.

## Cosa fa

Lavora in **due tempi**, separati da [approval-gate](approval-gate.md):

1. **`dry_run`** (il default). Legge i finding sulla porta `findings`, legge
   i file dal branch di destinazione e calcola il **piano**: ogni PR con il
   branch, il file e le righe esatte da cambiare (prima e dopo). Non scrive
   nulla. Il piano esce su `plan`, solo se c'è almeno una PR da aprire.
2. **`apply`**. Un secondo nodo riceve il piano sulla porta `plan` e apre
   esattamente quelle PR, senza ricalcolarle: ciò che si apre è ciò che una
   persona ha visto e approvato.

La porta `plan` ha **`RequiresApproval`** (vedi
[02-contract](../plugin-dev/02-contract.md)): l'host accetta su quella
porta solo ciò che esce dall'uscita `approved` di approval-gate. Un workflow
che la collega direttamente al dry run, o all'uscita `pending` o `rejected`
del gate, viene rifiutato alla creazione; e un valore sulla porta che non
sia passato dal gate nello stesso run (per esempio da `POST
/api/plugins/execute` o da un agente) viene rifiutato prima di avviare il
plugin. La garanzia è dell'host, non del plugin.

Le correzioni sono di due tipi:

- **Bump di una dipendenza** per i finding `package-vuln` di
  [osv-lookup](osv-lookup.md) (da [repo-scan](repo-scan.md) o
  [lockfile-inventory](lockfile-inventory.md)) nei manifest `go.mod`,
  `package.json`, `requirements*.txt` e `pom.xml`. Per ogni vulnerabilità
  si prende la versione corretta più bassa sopra quella installata e nello
  stesso ramo, poi la più alta fra queste: **solo patch e minor** (con la
  major 0 anche una minor è una rottura, come in semver). Le
  pre-release non valgono. Le vulnerabilità che richiederebbero una major
  restano elencate nella PR come aperte. Il pacchetto deve essere
  dichiarato nel manifest: una dipendenza transitiva si corregge
  aggiornando chi la richiede, e il nodo lo dice.
- **Patch dell'infrastruttura come codice** per i finding `iac-misconfig`
  di [iac-scan](iac-scan.md), da un piccolo insieme di **modelli
  revisionati** (`plugins/remediationpr/modelli.json`): container
  privilegiato (`KSV-0017`), `allowPrivilegeEscalation` (`KSV-0001`), i
  quattro flag del blocco dell'accesso pubblico S3 (`AWS-0086`, `0087`,
  `0091`, `0093`). Ogni modello cambia una sola riga, che deve avere
  esattamente la forma attesa e stare fra le righe che trivy indica per il
  finding. Se la configurazione errata nasce da un attributo assente (il
  caso più frequente) il modello non si applica e la correzione resta
  manuale: il nodo non inventa YAML o HCL.

**I lockfile non si rigenerano**: senza il package manager non si può farlo
in modo affidabile. Lo fa la CI (o una persona) prima del merge, e la PR lo
dichiara con il comando da usare (`go mod tidy`, `npm install`, ...).

Il **branch** deriva dal contenuto della correzione:
`<branch_prefix><pacchetto o modello>-<id>`, con `id` = sha256[:12] di
provider, host, repository, branch di destinazione, file e righe. La stessa
correzione ha sempre lo stesso branch: se esiste già, la PR non si
ripropone (`exists`), né in dry run né in apply.

Il piano porta un **digest** sha256 del suo contenuto, e ogni PR un `id`
derivato dalle sue righe: un piano modificato dopo il dry run (a mano, o da
un nodo in mezzo) viene rifiutato. In apply il file si rilegge dal branch di
destinazione: se una delle righe del piano non è più quella, la PR non si
apre (`skipped`, "rieseguire il dry run"). La scrittura usa lo sha del blob
(GitHub) o l'ultimo commit (GitLab) letti in quel momento, così che un
commit arrivato nel frattempo faccia fallire la scrittura invece di essere
sovrascritto.

Su GitHub: branch da `git/refs`, un commit con l'API contents, la PR con
`draft: true`, le etichette. Su GitLab: un commit con `start_branch` (che
crea il branch) e la merge request con il prefisso `Draft:` e
`remove_source_branch`. Se l'apertura della PR fallisce dopo la creazione
del branch, il branch viene tolto, perché non blocchi il run successivo.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `mode` | stringa | `dry_run` | `dry_run` o `apply` |
| `provider` | stringa | — | Obbligatorio. `github` o `gitlab` |
| `base_url` | stringa | `https://api.github.com` o `https://gitlab.com/api/v4` | Enterprise Server: `https://github.azienda.it/api/v3`. Solo `https://` (salvo `allow_insecure_http`); l'host deve stare in `REMEDIATION_PR_ALLOWED_HOSTS` se la lista è impostata |
| `repo` | stringa | — | Obbligatorio. `owner/nome` su GitHub, `gruppo/…/progetto` (fino a 10 livelli) su GitLab |
| `base_branch` | stringa | — | Branch di destinazione. Vuoto = il branch di default del repository, letto in dry run e fissato nel piano |
| `token_env` | stringa | — | Obbligatorio. **Nome** della variabile d'ambiente con il token (da elencare in `PLUGIN_ENV_ALLOW`), mai il valore |
| `manifests` | lista | `go.mod`, `package.json`, `requirements.txt`, `pom.xml` | Fino a 20 percorsi nel repository, relativi e senza `..` |
| `iac_templates` | booleano | true | Patch IaC dai modelli revisionati |
| `asset` | stringa | — | Glob sull'asset dei finding. Vuoto = solo i finding il cui asset è la URL del repository (`https://…/<repo>`, con o senza `.git`) |
| `min_severity` | gravità | `medium` | |
| `max_prs` | intero | 5 | Massimo 20. PR per esecuzione, in dry run e in apply |
| `branch_prefix` | stringa | `checkmate/fix-` | Lettere, cifre, `.`, `_`, `/`, `-`, al massimo 40 caratteri |
| `labels` | lista | — | Fino a 10 etichette, ≤ 50 caratteri, senza virgole |
| `allow_insecure_http` | booleano | false | Solo laboratorio |
| `ca_file`, `server_name`, `insecure_skip_verify` | | | Come in [jira-ticket](jira-ticket.md#configurazione), per un server con CA interna |
| `retries` | intero | 2 | Massimo 5. Ritentativi su 429 e 5xx (le scritture solo su 429, 503 o se la richiesta non è partita) |
| `timeout_ms` | intero | 120000 | Massimo 300000 |

I valori fuori scala e i campi sconosciuti vengono rifiutati con un errore.

Variabili dell'operatore (da elencare in `PLUGIN_ENV_ALLOW`):

| Variabile | Effetto |
|---|---|
| `REMEDIATION_PR_ALLOWED_REPOS` | Lista separata da virgole di repository (`owner/nome` o `host/owner/nome`). **Obbligatoria in apply**: senza, il nodo non scrive. Il token è fine-grained, ma la lista impedisce che un workflow lo usi su un altro repository a cui arriva |
| `REMEDIATION_PR_ALLOWED_HOSTS` | Lista di host ammessi per `base_url` |

Il token serve anche in dry run, per leggere i file. Su GitHub basta un
token fine-grained limitato al repository con *Contents* e *Pull requests*
in scrittura (in sola lettura per il solo dry run); su GitLab un project
access token con `api`.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `findings` | `findings` | Solo in `dry_run`: i finding `package-vuln` e `iac-misconfig` da correggere. Gli altri kind e i finding `resolved` di finding-events si ignorano |
| ingresso `plan` | `any`, **`RequiresApproval`** | Solo in `apply`: il piano del dry run, dall'uscita `approved` di approval-gate |
| uscita `plan` | `any` | Solo in dry run e solo con almeno una PR: `format`, `provider`, `base_url`, `repo`, `base_branch`, `summary` (una riga per PR, per chi approva), `digest`, `items` (per PR: `id`, `type` `dependency-bump` o `iac-template`, `branch`, `file`, `title`, `changes` con `line`, `before`, `after`, e `ecosystem`, `package`, `from`, `to`, `fixes`, `still_open` o `template`, `checks`, `description`; `findings` con le impronte) |
| uscita `prs` | `any` | Una riga per PR: `action` (`planned`, `opened`, `exists`, `skipped`, `error`), `id`, `branch`, `file`, `title`, `number`, `url`, `reason` |
| uscita `summary` | `any` | `mode`, `provider`, `repository`, `actions` (conteggi), `plan_digest`, `warnings` (finding di altri asset, sotto soglia, senza versione corretta o senza modello) |

Usare la stessa porta per il dato sbagliato è un errore: `plan` in dry run,
`findings` in apply. In apply il nodo **fallisce** solo se nessuna PR si
apre e almeno una dà errore; altrimenti gli errori restano nelle righe di
`prs`.

## Finding

Nessuno: il nodo non emette `findings`.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Piano dei bump dalle vulnerabilità dei lockfile

```json
{"provider": "github", "repo": "example/shop", "token_env": "REMEDIATION_PR_TOKEN", "min_severity": "high", "max_prs": 3}
```

[repo-scan](repo-scan.md) legge i lockfile del repository,
[osv-lookup](osv-lookup.md) trova le vulnerabilità e remediation-pr in
dry run calcola le PR di bump dei manifest, senza scrivere. Il piano va ad
[approval-gate](approval-gate.md), che manda la richiesta con
[notify](notify.md).

```
repo-scan ──packages──▶ osv-lookup ──findings──▶ remediation-pr (dry_run) ──plan──▶ approval-gate.in
                                                                        approval-gate ──pending──▶ notify
```

### Apertura delle PR approvate

```json
{"mode": "apply", "provider": "github", "repo": "example/shop", "token_env": "REMEDIATION_PR_TOKEN", "max_prs": 3, "labels": ["security", "dependencies"]}
```

Il secondo nodo riceve sulla porta `plan` solo ciò che esce da `approved` e
apre le PR in bozza del piano, con le etichette indicate. Il repository
deve stare in `REMEDIATION_PR_ALLOWED_REPOS`.

```
remediation-pr (dry_run) ──plan──▶ approval-gate ──approved──▶ remediation-pr (apply).plan
```

### Patch IaC su GitLab

```json
{"provider": "gitlab", "base_url": "https://gitlab.example.com/api/v4", "repo": "platform/infra", "base_branch": "main", "token_env": "GITLAB_REMEDIATION_TOKEN", "min_severity": "medium"}
```

Le configurazioni errate di [iac-scan](iac-scan.md) con un modello
revisionato (container privilegiati, blocco dell'accesso pubblico S3)
diventano merge request in bozza sul branch `main`, dopo l'approvazione
(un secondo nodo con `"mode": "apply"`).

```
iac-scan ──findings──▶ remediation-pr (dry_run) ──plan──▶ approval-gate ──approved──▶ remediation-pr (apply)
```

## Limiti

- Un file per PR: un bump che dovrebbe toccare due manifest (un monorepo)
  diventa il bump del primo manifest della lista che dichiara il pacchetto.
- Solo versioni scritte in chiaro: in `package.json` una versione esatta o
  con `^`, `~`, `>=`, `=`; in `requirements` solo `==` (con `--hash` va
  rigenerato con pip-compile); in `pom.xml` solo `<version>` sulla stessa
  riga, non le proprietà `${…}`, il `dependencyManagement` o il parent; in
  `go.mod` non i moduli con `replace`, `+incompatible` o pseudo-versioni.
  In questi casi la riga di `prs` è `skipped` con il motivo.
- Le versioni si confrontano come numeri (semver, PEP 440 e Maven nei casi
  comuni), non con le regole complete di ogni ecosistema.
- Se il manifest chiede già la versione corretta (per esempio `^4.17.21`
  con un lockfile fermo a 4.17.15) non c'è nulla da cambiare nel manifest:
  va rigenerato il lockfile, e il nodo lo dice.
- I modelli IaC sono pochi per scelta: un modello nuovo è codice che scrive
  in un repository altrui e si aggiunge solo dopo una revisione.
- Un piano approvato vale finché le righe non cambiano: dopo un commit sul
  file va rifatto il dry run.

## Sicurezza

- **Legame segreto-host**: il token va solo all'host di `base_url`; `api.github.com` e `gitlab.com`, i default, sono sempre ammessi. La variabile deve essere legata all'host in `PLUGIN_SECRET_HOSTS` (`NOME@host`, vedi [SECURITY](../SECURITY.md#legame-segreto-host)): senza legame il segreto non parte e il nodo fallisce.
- Nessuna scrittura senza approvazione: la porta `plan` ha
  `RequiresApproval` e l'host lo verifica sia alla creazione del workflow
  sia prima di ogni esecuzione. Le porte si leggono per nome esatto, senza
  la tolleranza sui nomi degli altri nodi.
- In apply il piano è ricontrollato campo per campo come dato non fidato:
  decodifica stretta, digest, provider, `base_url` e repository uguali alla
  config, `id` e branch ricalcolati dalle righe, branch dentro
  `branch_prefix`, percorsi relativi senza `..` né `.git`, righe senza a
  capo e di al massimo 4096 caratteri.
- **Mai merge**, mai force push, mai scritture su branch esistenti: il nodo
  crea solo branch nuovi sotto `branch_prefix` e PR in bozza.
- Il token si indica per nome di variabile, va solo all'host di `base_url`
  e viene tolto da errori e risposte riportate. Tutto il traffico passa da
  netguard.
- Il corpo della PR è Markdown con ogni campo che arriva da finding o file
  passato dall'escape, le menzioni (`@`, `#`) neutralizzate e le righe
  cambiate in un blocco di codice che il contenuto non può chiudere.
- I finding di un altro repository non diventano PR: senza `asset` in
  config valgono solo quelli con l'asset del repository indicato.

## Plugin collegati

- [approval-gate](approval-gate.md): la decisione fra dry run e apply.
- [osv-lookup](osv-lookup.md), [repo-scan](repo-scan.md),
  [lockfile-inventory](lockfile-inventory.md): le vulnerabilità delle
  dipendenze.
- [iac-scan](iac-scan.md): le configurazioni errate dell'infrastruttura.
- [vuln-priority-intel](vuln-priority-intel.md), [kev-check](kev-check.md):
  per proporre prima le correzioni che contano.
- [github-issue](github-issue.md): un issue per ciò che non si corregge con
  una PR.
