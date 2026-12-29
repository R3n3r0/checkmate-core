# repo-scan

Categoria `scan`, binario `repo-scan` (`plugins/reposcan`), runtime
subprocess. Richiede `betterleaks` nel rootfs del plugin (`Requires`);
`opengrep` serve solo con `sast` ed è facoltativo. Nell'immagine Docker
Betterleaks 1.10.1 c'è sempre, opengrep 1.33.1 con `--build-arg OPENGREP=1`
(circa +45 MB), entrambi scaricati con sha256 verificato.

```sh
make rootfs NAME=repo-scan CMDS="betterleaks opengrep" DATA=/etc/ssl/certs
```

## Cosa fa

Analizza un **repository git** e ne porta fuori tre cose:

- i **segreti committati** (token, chiavi cloud, chiavi private), con le
  regole di [Betterleaks](https://github.com/betterleaks/betterleaks) (MIT,
  dagli autori di gitleaks): nell'albero di HEAD e nelle versioni dei file
  degli ultimi `history_depth` commit. Un segreto tolto dal codice ma
  rimasto nella storia resta un finding: chi clona il repository lo legge
  ancora, finché non viene revocato;
- i risultati **SAST** di [opengrep](https://github.com/opengrep/opengrep)
  (LGPL-2.1, fork di Semgrep CE), facoltativi (`sast`), con le regole
  incluse e quelle montate dall'operatore;
- i **pacchetti** dei lockfile di HEAD (package-lock, yarn, pnpm, go.mod,
  requirements, poetry, Pipfile, Cargo, composer, Gemfile, pom.xml, NuGet),
  con lo stesso parser di [lockfile-inventory](lockfile-inventory.md)
  (`plugins/lockfilekit`), sull'uscita `packages` per
  [osv-lookup](osv-lookup.md).

Il **clone** lo fa il plugin, con go-git: è una connessione del plugin come
le altre, quindi passa da netguard (metadata cloud e link-local sempre
bloccati, reti private con `NETGUARD_BLOCK_PRIVATE=1`), con un tetto ai byte
scaricati (`max_download_mb`). È shallow (`history_depth` commit), di un
solo riferimento (il branch di default, `branch` o `tag`) e senza tag. Nulla
del repository viene eseguito: go-git non ha hook, filtri né configurazione
locale, e non c'è checkout. Il plugin legge gli oggetti e scrive in una
cartella 0700 della sua `/tmp`, cancellata a fine esecuzione, solo i file
che analizza:

- l'albero di HEAD in `files/h/`;
- ogni versione diversa di un file nei commit precedenti, una volta sola, in
  `files/v/<n>/`, con il commit più vecchio (entro `history_depth`) che la
  contiene.

Link simbolici e submodule non diventano mai file; i file binari (un byte
nullo nei primi 8000), quelli oltre `max_file_kb` e quelli in
`exclude_paths` sono saltati e contati in `result.skipped`.

**Le soppressioni del repository non valgono**, salvo
`honor_suppressions`: i file `.gitleaksignore`, `.betterleaksignore` e
`.semgrepignore` non vengono scritti, e i commenti `gitleaks:allow` e
`nosemgrep` sono ignorati (`--ignore-gitleaks-allow`, `--disable-nosem`).
Chi scrive il codice non deve poter spegnere da sé il controllo; le
eccezioni si decidono con [finding-filter](finding-filter.md) o con il
triage.

### Regole SAST e licenze

Le regole incluse (`plugins/reposcan/regole/checkmate.yaml`) sono **scritte
per checkmate** e distribuite con la sua licenza: poche, prudenti, per
difetti riconoscibili dalla sintassi (verifica TLS disattivata in Go,
Python e Node.js, `yaml.load` senza Loader sicuro, `shell=True` e `sh -c`
con un comando non costante, `eval` dinamico, `pickle`, MD5 e SHA-1 in
Java). Hanno id `checkmate-*`.

Le regole del **Semgrep Registry non sono incluse e non vanno incluse**: la
Semgrep Rules License v1.0 non ne permette la distribuzione in un prodotto
commerciale o SaaS. Il repository opengrep-rules è archiviato dal novembre
2025. Un pack più ampio, con licenza adatta (permissiva o AGPL se va bene
per l'installazione), si **monta nel rootfs** del plugin e si indica in
`sast_rules_dir`: è una scelta dell'operatore, che ne verifica la licenza.
opengrep riceve solo file locali, mai un nome del registry né `auto`.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `repo_url` | stringa | — | `https://host/percorso(.git)`. Niente credenziali nella URL, niente query né frammento. Vuoto = dal nodo a monte |
| `source_path` | stringa | — | Campo da cui leggere la URL se in ingresso arriva un oggetto (senza: `repo_url` dell'oggetto) |
| `asset` | stringa | — | Asset dei finding. Vuoto = la URL senza `.git`, come [iac-scan](iac-scan.md) |
| `branch`, `tag` | stringa | — | Al massimo uno. Vuoto = il branch di default |
| `history_depth` | intero | 50 | 1–1000 commit, dal più recente. 1 = solo HEAD |
| `secrets` | booleano | true | Segreti con Betterleaks |
| `sast` | booleano | false | SAST con opengrep: senza opengrep nel rootfs il nodo fallisce con un errore chiaro |
| `packages` | booleano | true | Pacchetti dei lockfile di HEAD |
| `builtin_rules` | booleano | true | Le regole SAST incluse |
| `sast_rules_dir` | stringa | — | Percorso assoluto, nel rootfs del plugin, di una cartella di regole opengrep (`.yaml`, `.yml`, al massimo 4096 file). Solo con `sast` |
| `honor_suppressions` | booleano | false | Rispetta `.gitleaksignore`, `.betterleaksignore`, `.semgrepignore`, `gitleaks:allow` e `nosemgrep` |
| `exclude_paths` | lista | — | Fino a 50 glob sui percorsi del repository (`*` vale anche `/`), es. `vendor/*`, `*.min.js` |
| `include_dev` | booleano | false | Tiene le dipendenze di sviluppo dei lockfile |
| `min_severity` | stringa | — | `low`, `medium`, `high`, `critical` |
| `token_env` | stringa | — | **Nome** della variabile d'ambiente con il token del repository privato (da elencare in `PLUGIN_ENV_ALLOW`) |
| `token_kind` | stringa | — | `github` (utente `x-access-token`), `gitlab` (`oauth2`) o `basic` (utente in `token_user`). Va con `token_env` |
| `token_user` | stringa | — | Solo con `token_kind` `basic` |
| `token_host` | stringa | — | Host a cui il token può andare. Vuoto = quello di `repo_url`; obbligatorio con la sorgente dal nodo a monte |
| `max_download_mb` | intero | 200 | 1–2048 MiB scaricati dal clone |
| `max_files` | intero | 20000 | 1–100000 file scritti (HEAD più versioni); oltre, il resto non è analizzato e `result.warnings` lo dice |
| `max_file_kb` | intero | 1024 | 1–16384 KiB per file. I lockfile di HEAD vanno all'inventario fino a 32 MiB |
| `max_findings` | intero | 5000 | Massimo 10000. Oltre il tetto l'uscita `findings` non viene emessa |
| `max_packages` | intero | 10000 | Massimo 50000. Oltre il tetto l'uscita `packages` non viene emessa |
| `timeout_ms` | intero | 300000 | Massimo 540000, sotto il timeout del nodo |

I valori fuori scala e i campi sconosciuti vengono rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `source` | `any` | La URL del repository: stringa, oggetto con `repo_url`, o il campo `source_path` |
| uscita `result` | `any` | `source`, `asset`, `commit` (HEAD), `branch`/`tag`, `history_commits`, `files` (di HEAD), `versions` (precedenti), `skipped` (per motivo: `symlink`, `submodule`, `binary`, `too_large`, `excluded`, `suppression_file`, …), `checks` (`secrets`, `sast`, `packages`: `done`, `failed`, `off`), `findings`, `by_severity`, `by_kind`, `packages`, `findings_emitted`, `suppressions_honored`, `warnings` |
| uscita `issues` | `any` | Una riga per segreto o risultato SAST: `kind`, `rule`, `file`, `line`, `severity`, `in_head`, `title` (e `masked` per i segreti). È la tabella della UI |
| uscita `packages` | `inventory` | `{source: "repo-scan", asset, packages, files, dev_skipped}`: ogni pacchetto con `asset`, `name`, `version`, `ecosystem`, `purl`, `file`, `origin` (`repo`), `dev`. La forma di lockfile-inventory, per [osv-lookup](osv-lookup.md) |
| uscita `findings` | `findings` | Finding `code-secret` e `sast`, vedi sotto |

Il nodo **fallisce** se il clone non riesce (host rifiutato da netguard,
token sbagliato, oltre `max_download_mb`, timeout): nessuna uscita, i
finding dei run precedenti restano aperti. Se fallisce un controllo dopo il
clone (Betterleaks o opengrep con un errore), il nodo riesce ma **non emette
`findings`**: `checks` dice quale controllo è fallito e perché, e i finding
aperti non si risolvono per un controllo che non c'è stato. Con `secrets` e
`sast` entrambi spenti l'uscita `findings` non c'è mai.

## Finding

Asset: la URL del repository senza `.git` e barra finale
(`https://github.com/example/shop`), come iac-scan, oppure `asset` della
config. I finding non hanno porta.

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `code-secret` | `<regola>/<file>/<impronta>` (`secretmask`) | high se il segreto è in HEAD, medium se è solo nella storia recente | Un segreto committato. Evidence: `masked`, `hash`, `ruleset` (`betterleaks`), `ruleset_version`, `mask_version`, `rule`, `file`, `in_head`, `commit`, `start_line`, `end_line`, `occurrences` (versioni in cui compare), `context` (la riga con il segreto mascherato), `description` |
| `sast` | `<regola>/<file>/<impronta delle righe>` | `ERROR` high, `WARNING` medium, `INFO` low (e `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` di opengrep) | Un risultato di una regola. L'impronta è sha256[:12] delle righe trovate (al massimo 10) con gli spazi normalizzati: spostare o reindentare il codice non crea un finding nuovo, modificarlo sì. Evidence: `rule`, `file`, `start_line`, `end_line`, `snippet_hash`, `rule_source` (`builtin`, `operator`), `cwe`, `owasp`, `confidence`, `commit`. Mai il codice |

Lo stesso segreto nello stesso file, in HEAD e in versioni precedenti, è un
finding solo, con la riga e il commit di HEAD. L'impronta è quella di
`plugins/secretmask`: la stessa di [js-secrets](js-secrets.md) per lo
stesso segreto nel bundle pubblico, e la regola `secret-in-production` di
[finding-correlate](finding-correlate.md) li lega in una issue critical.

L'id delle regole SAST nella Key è quello scritto nella regola: opengrep
antepone il percorso del file di regole, che il plugin toglie, così che
spostare il mount non cambi i finding.

Esempi: `github-pat/.env/da6666163a06`,
`checkmate-python-yaml-unsafe-load/src/app.py/118300808fa1`.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Segreti nel repository e nel bundle pubblico

```json
{"repo_url": "https://github.com/example/shop", "history_depth": 50}
```

repo-scan cerca i segreti negli ultimi 50 commit del repository e
[js-secrets](js-secrets.md) nel JavaScript del sito.
[finding-correlate](finding-correlate.md) lega lo stesso segreto (stessa
impronta) trovato in tutti e due con la regola `secret-in-production`:
è arrivato in produzione, e [notify](notify.md) avvisa subito.

```
repo-scan ──findings──▶ finding-correlate ──findings──▶ notify
js-secrets ──findings──▶ finding-correlate.findings_b
```

### Dipendenze di un repository privato verso osv-lookup

```json
{"repo_url": "https://gitlab.example.com/platform/api.git", "branch": "main", "secrets": false, "token_env": "GITLAB_REPO_TOKEN", "token_kind": "gitlab"}
```

Il token arriva dalla variabile `GITLAB_REPO_TOKEN` (da elencare in
`PLUGIN_ENV_ALLOW`) e va solo a `gitlab.example.com`, come utente `oauth2`.
Solo i lockfile di HEAD: l'uscita `packages` va a
[osv-lookup](osv-lookup.md) e [vuln-priority-intel](vuln-priority-intel.md)
decide la priorità. Da lì [remediation-pr](remediation-pr.md) può proporre
il bump dopo un'approvazione.

```
repo-scan ──packages──▶ osv-lookup ──findings──▶ vuln-priority-intel
```

### SAST con le regole montate dall'operatore

```json
{"repo_url": "https://github.com/example/api", "sast": true, "sast_rules_dir": "/opt/rules", "min_severity": "medium", "exclude_paths": ["vendor/*", "*.min.js"], "history_depth": 1}
```

Con opengrep nell'immagine (`--build-arg OPENGREP=1`) e un pack di regole
con licenza adatta montato in `/opt/rules` del rootfs del plugin, oltre
alle regole incluse. Restano i risultati medium e superiori, fuori da
`vendor/` e dai file minificati; [finding-filter](finding-filter.md) toglie
le eccezioni e [github-issue](github-issue.md) apre gli issue.

```
repo-scan ──findings──▶ finding-filter ──kept──▶ github-issue
```

### Elenco di repository da un CSV

```json
{"source_path": "repo", "history_depth": 20, "timeout_ms": 240000}
```

Un nodo [csv](csv.md) con colonna `repo` fa girare il nodo una volta per
repository; [collect](collect.md) riunisce i finding in un report unico.
Senza `token_env` funziona solo con repository pubblici; con il token serve
anche `token_host`.

```
csv (repo) ──out──▶ repo-scan ──findings──▶ collect ──▶ markdown-report
```

## Limiti

- go-git non supporta il partial clone (`--filter=blob:limit`): il clone è
  shallow e il tetto è sui byte scaricati. Un repository con molti binari
  grandi nella storia recente arriva presto a `max_download_mb`: abbassare
  `history_depth`.
- La storia è limitata a `history_depth` commit sul riferimento scelto: un
  segreto più vecchio, o solo in un altro branch, non si vede. Un segreto
  presente in una versione al di là del limite e poi tolto risulta risolto,
  ma resta valido finché non lo si revoca.
- Le versioni precedenti sono i file dell'albero di ogni commit, non le
  diff: un segreto aggiunto e tolto fra due commit dentro il limite si vede;
  la riga è quella della versione del file.
- SAST solo su HEAD, e solo con le regole incluse (poche) o montate. Niente
  analisi fra file (inter-file) né taint di opengrep Pro.
- Betterleaks non legge archivi né contenuti codificati oltre ciò che fa da
  sé (`--max-archive-depth 0`): un segreto in uno zip committato non si
  vede. I file binari sono saltati.
- Un lockfile che non si interpreta è un avviso, non un errore; le versioni
  non risolte (proprietà del pom, intervalli) non vanno a osv-lookup.

## Sicurezza

- **Legame segreto-host**: il token va solo all'host del repository; `github.com` e `gitlab.com` sono sempre ammessi. La variabile deve essere legata all'host in `PLUGIN_SECRET_HOSTS` (`NOME@host`, vedi [SECURITY](../SECURITY.md#legame-segreto-host)): senza legame il segreto non parte e il nodo fallisce.
- Nessun argomento arbitrario arriva alle righe di comando: opzioni
  tipizzate, i percorsi sono quelli della cartella del run e il bersaglio è
  sempre dopo `--`. Betterleaks gira **senza `--validation`**: nessuna
  chiamata alle API dei provider con il segreto trovato. Né Betterleaks né
  opengrep caricano configurazioni dal repository (`--config` solo con file
  del plugin, mai `--unsafe-auto-load-config`).
- I due strumenti non devono fare rete: girano con `HTTP_PROXY` e
  `HTTPS_PROXY` verso una porta chiusa di 127.0.0.1, senza variabili
  `*_TOKEN`, `BETTERLEAKS_*`, `GITLEAKS_*`, `SEMGREP_*` e `OPENGREP_*`
  dell'ambiente, con `HOME` e `TMPDIR` nella cartella del run e il controllo
  di versione di opengrep spento.
- Il **segreto non lascia mai il processo**: Betterleaks lo riporta in
  chiaro su stdout, il plugin ne calcola l'impronta e lo maschera
  (`secretmask.Evidenza`, `secretmask.Redigi` per il contesto), e non lo
  scrive in Key, titolo, evidence, result, log o errori. Gli errori degli
  strumenti riportano solo la prima riga di stderr. I test lo verificano
  con `secretmask.Trapela`.
- Il token del repository arriva a go-git come autenticazione HTTP, mai in
  una URL né in argv; va solo all'host di `token_host` (o di `repo_url`), ed
  è tolto dai messaggi d'errore.
- Autore ed email dei commit non vengono letti né riportati: in evidence c'è
  solo lo SHA del commit.
- Il clone non può uscire dalla cartella del run: nomi `..`, `.git`, con
  barre o byte nulli nei tree vengono rifiutati, i file si creano con
  `O_EXCL` e permessi 0600.

## Plugin collegati

- [js-secrets](js-secrets.md) e [finding-correlate](finding-correlate.md):
  lo stesso segreto nel bundle pubblico e nel repository
  (`secret-in-production`).
- [iac-scan](iac-scan.md): le configurazioni dell'infrastruttura come codice
  dello stesso repository, con lo stesso asset.
- [lockfile-inventory](lockfile-inventory.md): lo stesso parser dei lockfile,
  da URL o da un mount.
- [osv-lookup](osv-lookup.md), [kev-check](kev-check.md),
  [vuln-priority-intel](vuln-priority-intel.md): le vulnerabilità dei
  pacchetti.
- [remediation-pr](remediation-pr.md): la PR di bump, dopo
  [approval-gate](approval-gate.md).
- [sarif-export](sarif-export.md), [github-issue](github-issue.md):
  i risultati nella code scanning o negli issue.
