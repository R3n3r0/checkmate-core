# github-issue

Apre o aggiorna issue GitHub a partire dai finding di un run: un issue per
finding, senza doppioni fra un run e l'altro. Funziona con github.com e con
GitHub Enterprise Server (`base_url`).

Il nodo **non** emette un'uscita `findings`: l'host attribuisce i finding al
nodo che li emette, e un nodo di consegna non deve poterli risolvere.

GitLab non è supportato: le API di issue, etichette e ricerca sono diverse
abbastanza da meritare un plugin a parte (lavoro futuro).

## Ingresso

Porta `findings` (tipo `findings`), obbligatoria: come
[jira-ticket](jira-ticket.md#ingresso). I finding si trattano in ordine di
gravità decrescente.

## Configurazione

| Campo | Tipo | Default | Note |
|---|---|---|---|
| `base_url` | stringa | `https://api.github.com` | Enterprise Server: `https://github.azienda.it/api/v3` |
| `owner` | stringa | — | Obbligatorio. Utente o organizzazione |
| `repo` | stringa | — | Obbligatorio |
| `token_env` | stringa | — | Obbligatorio. **Nome** della variabile d'ambiente con il token |
| `min_severity` | gravità | `medium` | |
| `labels` | lista | — | Etichette aggiuntive, al massimo 20, ≤ 50 caratteri, senza virgole. Il prefisso `checkmate-` è riservato |
| `dedupe` | `label` \| `marker` | `label` | Vedi "Deduplicazione" |
| `on_existing` | `update` \| `comment` \| `skip` | `update` | Cosa fare con un issue aperto il cui finding è cambiato |
| `update_on_title_change` | booleano | false | Considera cambiato anche un titolo diverso |
| `on_closed` | `skip` \| `reopen` \| `create` | `skip` | Cosa fare se esiste solo un issue chiuso |
| `max_issues` | intero | 20 | Massimo 200. Scritture per esecuzione |
| `max_findings` | intero | 200 | Massimo 2000. Ognuno costa una richiesta di ricerca |
| `dry_run` | booleano | false | Cerca ma non scrive |
| `allow_insecure_http` | booleano | false | Solo laboratorio |
| `ca_file`, `server_name`, `insecure_skip_verify` | | | Come in [jira-ticket](jira-ticket.md#configurazione), per un Enterprise Server con CA interna |
| `retries` | intero | 2 | Massimo 5. Ritentativi su 429 e 5xx |
| `timeout_ms` | intero | 120000 | Massimo 300000 |

## Uscite

| Porta | Contenuto |
|---|---|
| `issues` | Un elemento per finding: `action`, `issue` (numero), `url`, `fingerprint`, `label`, `asset`, `kind`, `key`, `severity`, `title`, `reason` |
| `summary` | `actions`, `below_threshold`, `discarded`, `dry_run`, `repository` |

Azioni: `created`, `updated`, `commented`, `reopened`, `unchanged`,
`skipped`, `error`, e in dry run `would_create`, `would_update`,
`would_comment`, `would_reopen`.

## Deduplicazione

Ogni issue creato porta le etichette `checkmate`, `checkmate-<impronta[:16]>`
e `checkmate-sev-<gravità>`, e nel corpo un marcatore nascosto:

```
<!-- checkmate:fingerprint=<impronta> -->
```

- **`dedupe: label`** (default) chiede gli issue con l'etichetta, in ogni
  stato (`GET /repos/{owner}/{repo}/issues?labels=checkmate-…&state=all`).
  È precisa e vede subito gli issue appena creati. Le pull request con la
  stessa etichetta si scartano.
- **`dedupe: marker`** usa l'API di ricerca
  (`repo:owner/repo is:issue in:body "checkmate:fingerprint=…"`) e tiene solo
  gli issue il cui corpo contiene il marcatore esatto. Serve se le etichette
  non si possono usare, ma l'API di ricerca ha un limite stretto (30
  richieste al minuto) e indicizza con qualche ritardo: un issue appena
  creato può non essere trovato dal run immediatamente successivo.

Le decisioni sono quelle di [jira-ticket](jira-ticket.md#deduplicazione),
con in più `on_closed: reopen`, che riapre l'issue chiuso, ne riscrive
titolo e corpo e lascia un commento.

Se GitHub crea l'issue ma scarta le etichette (succede senza errore quando il
token non può assegnarle), il plugin se ne accorge dalla risposta, riporta
il motivo e **sospende le creazioni** del run: senza etichetta ogni run
aprirebbe un doppione.

Come per Jira, il plugin non chiude gli issue quando il finding sparisce:
non riceve i finding risolti.

## Configurare GitHub

1. Creare un **fine-grained personal access token** (Settings → Developer
   settings → Personal access tokens → Fine-grained tokens), meglio con un
   account di servizio:
   - *Repository access*: **Only select repositories**, solo il repository
     degli issue;
   - *Permissions*: **Issues: Read and write**. *Metadata: Read-only* viene
     aggiunto da GitHub. Nient'altro;
   - una scadenza.
2. In un'organizzazione con l'approvazione dei token attiva, farlo approvare.
3. In alternativa una GitHub App installata solo su quel repository con lo
   stesso permesso; il plugin però vuole un token già pronto, e i token di
   installazione scadono dopo un'ora.

Il token classico con scope `repo` funziona ma dà accesso a tutti i
repository dell'utente: da evitare.

Sull'host dello scanner:

```sh
GITHUB_ISSUE_TOKEN=github_pat_...
GITHUB_ISSUE_ALLOWED_HOSTS=api.github.com   # o l'host dell'Enterprise Server
PLUGIN_ENV_ALLOW=GITHUB_ISSUE_*
```

Nel nodo: `token_env: GITHUB_ISSUE_TOKEN`.

| Variabile | Serve a |
|---|---|
| `GITHUB_ISSUE_TOKEN` (o il nome indicato in `token_env`) | Il token. Va in `PLUGIN_ENV_ALLOW` |
| `GITHUB_ISSUE_ALLOWED_HOSTS` | Host ammessi in `base_url`. Vuota = nessun limite. Va in `PLUGIN_ENV_ALLOW`, altrimenti il limite non vale |

## Sicurezza

- **Legame segreto-host**: il token va solo all'host di `base_url`; `api.github.com`, il default, è sempre ammesso. La variabile deve essere legata all'host in `PLUGIN_SECRET_HOSTS` (`NOME@host`, vedi [SECURITY](../SECURITY.md#legame-segreto-host)): senza legame il segreto non parte e il nodo fallisce.
Valgono le note di [jira-ticket](jira-ticket.md#sicurezza): token solo da
variabile d'ambiente e mai in uscite o errori, `base_url` da limitare con
`GITHUB_ISSUE_ALLOWED_HOSTS`, netguard, niente redirect, `https`
obbligatorio, risposte lette per al massimo 2 MiB (ricerche) e 256 KiB, e
creazioni ritentate solo su 429/503.

Il corpo è Markdown, e i campi del finding non sono fidati:

- ogni campo su una riga passa da un escape dei caratteri speciali di
  CommonMark/GFM: niente enfasi, link, immagini (che farebbero caricare una
  URL esterna a chi apre l'issue), HTML, tabelle o intestazioni iniettate;
- `@` e `#` sono seguiti da uno spazio di larghezza zero: un `@utente` o un
  `#123` in un banner non notifica persone né collega issue;
- l'evidenza va in un blocco di codice delimitato da più backtick di quanti
  ne contenga, così non può chiuderlo;
- i riferimenti diventano link solo se sono URL `http(s)` senza spazi né
  caratteri speciali.

Un 403 con `X-RateLimit-Remaining: 0` ferma il nodo con un messaggio
esplicito; un 403 per limite secondario non si ritenta.

## Esempi di workflow

Prima prova senza scrivere nulla, per controllare soglia e volumi:

```
nmap-scan ──result──▶ cve-lookup ──findings──▶ github-issue
  {"owner": "example-org", "repo": "security-findings", "token_env": "GITHUB_ISSUE_TOKEN", "dry_run": true}
```

L'uscita `issues` riporta `would_create`, `would_update`, `would_comment`:
quando i numeri sono quelli attesi si toglie `dry_run`.

Solo high e critical, dopo le eccezioni, con un commento sugli issue già
aperti:

```
tls-check ──findings──▶ finding-filter ──kept──▶ github-issue
  {"owner": "example-org", "repo": "infra", "token_env": "GITHUB_ISSUE_TOKEN",
   "min_severity": "high", "labels": ["security", "vuln-scan"], "on_existing": "comment"}
```

GitHub Enterprise Server, molti sottodomini in un run solo:

```
subdomain-enum ──subdomain──▶ http-headers ──findings──▶ collect ──out──▶ github-issue
  {"base_url": "https://github.example.com/api/v3", "owner": "sec", "repo": "findings",
   "token_env": "GHE_ISSUE_TOKEN", "on_closed": "reopen", "max_issues": 10}
```

## Limiti

- Una richiesta di ricerca per finding esaminato: con migliaia di finding
  conviene alzare `min_severity` o filtrare a monte.
- Il corpo è riscritto a ogni aggiornamento (`on_existing: update`).
- Il comportamento è provato contro un server finto. In particolare non è
  verificato contro l'API reale se GitHub crea da sé le etichette
  `checkmate-*` che non esistono: la documentazione lo lascia intendere per
  chi ha accesso in scrittura. Se non lo fa, il plugin lo rileva e sospende
  le creazioni.

## Vedi anche

[jira-ticket](jira-ticket.md) per Jira, [finding-filter](finding-filter.md)
per le eccezioni prima dei ticket, [collect](collect.md) per i finding di un
ciclo, [siem-forward](siem-forward.md) per un evento per finding,
[ticket-sync](ticket-sync.md) per chiudere e riaprire gli issue dagli eventi
di [finding-events](finding-events.md).
