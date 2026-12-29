# lockfile-inventory

Categoria `inventory`, binario `lockfile-inventory` (`plugins/lockfileinventory`),
runtime subprocess. Non richiede comandi di sistema. Serve l'accesso HTTPS
solo per i lockfile indicati per URL; quelli in configurazione o in una
directory montata si leggono senza rete.

## Cosa fa

Legge i lockfile e i manifest delle dipendenze di un'applicazione e ne
ricava l'inventario dei pacchetti, con nome, versione, ecosistema OSV e
purl, nella stessa forma di [package-inventory](package-inventory.md) e
[sbom-import](sbom-import.md): collegato a [osv-lookup](osv-lookup.md)
controlla le dipendenze senza installare né eseguire nulla.

| File | Ecosistema | Cosa si legge |
|---|---|---|
| `package-lock.json`, `npm-shrinkwrap.json` | npm | `packages` (v2, v3) o l'albero `dependencies` (v1); i link e le versioni `file:`/`git` non risolte |
| `yarn.lock` | npm | yarn 1 e yarn 2+ (Berry); i pacchetti `workspace:`, `link:`, `portal:` non risolti |
| `pnpm-lock.yaml` | npm | `packages`, chiavi v5 (`/nome/1.0.0`), v6 (`/nome@1.0.0(peer)`) e v9 (`nome@1.0.0`) |
| `go.mod` | Go | `require`, con i `replace` applicati; un `replace` verso un percorso locale non risolto |
| `requirements*.txt` | PyPI | solo i requisiti fissati con `==` (o `===`); gli altri non risolti. Opzioni, `-r` e `--hash` ignorati |
| `poetry.lock` | PyPI | `[[package]]`; `category = "dev"` è di sviluppo; sorgenti diverse da PyPI non risolte |
| `Pipfile.lock` | PyPI | `default` e `develop` (sviluppo); senza `==` (git, percorso) non risolti |
| `Cargo.lock` | crates.io | i pacchetti con sorgente crates.io; i crate del workspace (senza `source`) si saltano, git non risolto |
| `composer.lock` | Packagist | `packages` e `packages-dev`; la `v` iniziale tolta, `dev-*` non risolto |
| `Gemfile.lock` | RubyGems | la sezione `GEM` (GIT e PATH sono sorgenti proprie); il suffisso di piattaforma tolto (`1.13.10-x86_64-linux` → `1.13.10`) |
| `pom.xml` | Maven | `dependencies`, con le versioni di `dependencyManagement` e le proprietà `${...}` del file; `scope: test` è di sviluppo |
| `packages.lock.json` | NuGet | le versioni `resolved` di ogni framework; i riferimenti `Project` si saltano |
| `packages.config` | NuGet | `id` e `version`; `developmentDependency` è di sviluppo |

Il formato si riconosce dal nome del file (anche l'ultimo segmento della
URL), poi dal contenuto; `format` lo forza.

**Origine.** Ogni pacchetto dice da dove viene (`origin`): `production` per
un file servito da un sito in esercizio, `repo` per la URL raw di un
repository (raw.githubusercontent.com, GitLab `/-/raw/`, Bitbucket,
Codeberg) e per il testo in configurazione, `mount` per un file della
directory montata. `origin` la forza. Un lockfile esposto in produzione dice
cosa gira davvero; quello del repository cosa girerà al prossimo rilascio.

**Versioni non risolte.** Una proprietà `${...}` che il `pom.xml` non
definisce, una versione presa dal parent o da un BOM, un requisito Python
non fissato, un riferimento git: non sono versioni da interrogare. Non vanno
a osv-lookup e sono elencate in `summary.unresolved` (fino a 100) con il
motivo.

I parser sono scritti nel plugin, con la libreria standard,
`golang.org/x/mod/modfile`, `yaml.v3` e `go-toml`, già dipendenze del
modulo: la roadmap proponeva [osv-scalibr](https://github.com/google/osv-scalibr)
(Apache-2.0) come libreria, ma porterebbe nel binario decine di moduli per
estrattori che qui non servono. Niente comandi esterni, niente script dei
gestori di pacchetti.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `urls` | lista | — | URL dei lockfile, https. Al massimo `max_files` |
| `mount_dir` | stringa | — | Directory montata nel rootfs del plugin, percorso assoluto e pulito, non `/` |
| `paths` | lista | — | File relativi a `mount_dir`; non possono uscirne |
| `text` | stringa | — | Un lockfile scritto in configurazione, al massimo 2 MiB |
| `filename` | stringa | — | Il nome del file di `text` (es. `poetry.lock`), per il formato |
| `format` | stringa | `auto` | `package-lock`, `yarn`, `pnpm`, `go.mod`, `requirements`, `poetry`, `pipfile`, `cargo`, `composer`, `gemfile`, `pom`, `nuget`, `packages-config` |
| `asset` | stringa | dalla URL | L'applicazione, asset dei finding di osv-lookup. Senza: `github.com/<owner>/<repo>` per GitHub, `<host>/<gruppo>/<progetto>` per GitLab, l'origine `schema://host[:porta]` per gli altri. Obbligatorio per i file di `mount_dir` e della config |
| `origin` | stringa | `auto` | `production`, `repo`, `mount` |
| `include_dev` | booleano | true | Con false le dipendenze di sviluppo si saltano (contate in `dev_skipped`) |
| `max_files` | intero | 20 | 1–100 |
| `max_file_bytes` | intero | 8 MiB | 1 byte–32 MiB per file; in tutto al massimo 128 MiB |
| `max_packages` | intero | 5000 | 1–10000. Oltre, il nodo **fallisce** invece di passare un inventario troncato |
| `allow_insecure_http` | booleano | false | Ammette URL e redirect `http://` (solo laboratorio) |
| `timeout_ms` | intero | 120000 | Massimo 120000 |

I campi sconosciuti e i valori fuori scala sono un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| `files` (ingresso) | `any` | Facoltativa. Una URL o una lista di URL; oggetti `{url}`, `{path}` (relativo a `mount_dir`), `{content|text|body, filename|name}`; finding `http-exposure` (`asset` + `key` con il nome di un lockfile); il corpo JSON di un lockfile già decodificato dal nodo [http](http.md); un testo |
| `packages` | `inventory` | `{"asset", "source": "lockfile", "packages": [...]}`; ogni pacchetto ha `asset`, `name`, `version`, `ecosystem`, `purl`, `file` (URL senza query, o il percorso), `origin`, `dev` se di sviluppo. È l'ingresso di osv-lookup, che prende l'asset da ogni riga |
| `summary` | `any` | `files` (per file: formato, ecosistema, origine, asset, pacchetti, voci), `packages`, `ecosystems`, `unresolved_count`, `unresolved`, `dev_skipped`, `warnings` |

La UI mostra una tabella `ecosystem`, `name`, `version`, `origin`, `file`,
`dev`.

Un pacchetto presente in più file con la stessa versione compare una volta,
di runtime se lo è in almeno uno. Per Go la versione esce senza la `v`
iniziale (come nel database di OSV), il purl la conserva.

**Un file che non si legge ferma il nodo.** Una URL che risponde con uno
status diverso da 200, una pagina HTML servita con 200 al posto del file, un
file che non si interpreta: il nodo fallisce con il nome del file. Un
inventario a cui manca un file farebbe risolvere a osv-lookup le
vulnerabilità dei pacchetti di quel file come se fossero corrette.

## Finding

Nessuno: è un inventario. I finding (`package-vuln`) li emette osv-lookup.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Dipendenze di un repository dalle URL raw

```json
{"urls": ["https://raw.githubusercontent.com/example-org/shop/main/package-lock.json", "https://raw.githubusercontent.com/example-org/shop/main/go.mod"]}
```

```
lockfile-inventory ─packages─▶ osv-lookup ─findings─▶ vuln-priority-intel ─findings─▶ notify
```

Due file dello stesso repository: l'asset diventa
`github.com/example-org/shop`, l'origine `repo`. osv-lookup cerca le
vulnerabilità di ogni pacchetto e [vuln-priority-intel](vuln-priority-intel.md)
decide la priorità SSVC di quelle con una CVE. Per un repository privato la
URL raw richiede un token: non va messo nella URL (le credenziali nella URL
sono rifiutate); si usa il nodo [http](http.md) con `bearer_token_env` e se
ne passa il corpo sulla porta `files`.

### Lockfile esposti sul sito in produzione

```json
{"origin": "production", "include_dev": false, "max_files": 10}
```

```
http-exposure ─findings─▶ extract ─out─▶ lockfile-inventory ─packages─▶ osv-lookup ─findings─▶ kev-check ─▶ notify
```

Le URL arrivano dal nodo a monte: un `composer.lock` o un
`package-lock.json` serviti dal sito dicono quali versioni girano davvero.
La porta `files` accetta anche finding con asset e percorso nella forma di
`http-exposure` (`asset` l'origine, `key` il percorso), purché il percorso
sia quello di un lockfile: il catalogo incluso in http-exposure oggi non ne
controlla, e per un sito noto si scrivono le URL in `urls`. Le dipendenze di
sviluppo, che in produzione di solito non ci sono, si saltano.

### Sorgenti montati nel rootfs del plugin

```json
{"mount_dir": "/scan/app", "paths": ["pom.xml", "worker/poetry.lock"], "asset": "billing-api"}
```

```
lockfile-inventory ─packages─▶ osv-lookup ─findings─▶ markdown-report
```

La pipeline monta il checkout nel rootfs del plugin (`/scan/app`, vedi
[05-sandbox.md](../plugin-dev/05-sandbox.md)). Le dipendenze del `pom.xml`
con una proprietà `${...}` non definita nel file, o con la versione presa
dal parent, compaiono in `summary.unresolved`; il resto va a osv-lookup con
l'asset `billing-api`.

## Limiti

- Legge i file, non risolve le dipendenze: un `pom.xml` con le versioni nel
  parent o in un BOM, un `requirements.txt` con intervalli, un `go.mod`
  senza il grafo completo di `go.sum` danno un inventario parziale (le non
  risolte sono elencate). I lockfile veri (`package-lock.json`, `yarn.lock`,
  `poetry.lock`, `Cargo.lock`, `composer.lock`, `Gemfile.lock`,
  `packages.lock.json`) sono completi.
- Il `pom.xml` si legge da solo: niente parent, profili o proprietà di
  sistema.
- Il `go.mod` elenca anche i moduli `// indirect` presenti; quelli
  selezionati solo nel grafo (non scritti) mancano.
- Non riconosce Gradle, SwiftPM, Conan, `mix.lock` né `uv.lock`.

## Sicurezza

- Nessun comando esterno, nessuno script dei gestori di pacchetti: i file si
  interpretano come dati, con tetti a dimensione, numero di file e
  pacchetti.
- Le URL passano da `netguard`: solo https (http con `allow_insecure_http`),
  niente credenziali nella URL, al massimo 5 redirect e mai verso http. La
  query della URL non compare in `file`, nel summary né negli errori.
- `mount_dir`: percorsi relativi che non ne escono, niente collegamenti
  simbolici, solo file regolari.
- Il `pom.xml` e `packages.config` si leggono con `encoding/xml` in modo
  strict: niente entità esterne.

## Plugin collegati

- [osv-lookup](osv-lookup.md): cerca le vulnerabilità dei pacchetti.
- [vuln-priority-intel](vuln-priority-intel.md), [kev-check](kev-check.md),
  [epss-score](epss-score.md): prioritizzano le CVE trovate.
- [sbom-import](sbom-import.md), [package-inventory](package-inventory.md):
  gli altri inventari nella stessa forma.
- [http-exposure](http-exposure.md), [http](http.md), [extract](extract.md):
  da dove arrivano i lockfile.
