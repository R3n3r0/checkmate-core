# osv-lookup

Categoria `scan`, binario `osv-lookup` (`plugins/osvlookup`), runtime subprocess.
Non richiede comandi di sistema né chiavi: basta un rootfs base e l'accesso
HTTPS a `api.osv.dev`.

## Cosa fa

Cerca su [OSV](https://osv.dev) le vulnerabilità note dei pacchetti di un
inventario, tipicamente quello di [package-inventory](package-inventory.md),
o di una lista di dipendenze. Lavora in due passi:

1. una `POST /v1/querybatch` (al massimo 1000 pacchetti per richiesta)
   trova gli identificativi delle vulnerabilità di ogni pacchetto;
2. una `GET /v1/vulns/{id}` per vulnerabilità legge gravità, versioni
   corrette e riferimenti. Entro `max_details`, con 4 richieste in parallelo.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `asset` | stringa | — | Host dell'inventario. Vuoto = `asset`/`host` del dato, altrimenti l'hostname della macchina su cui gira il plugin |
| `ecosystem` | stringa | — | Ecosistema OSV delle righe che non lo indicano: `Debian:12`, `Alpine:v3.20`, `Ubuntu:22.04:LTS`, `PyPI`, `npm`, `Go`, `Maven`... Vince su quello dedotto dal gestore |
| `max_packages` | intero | 2000 | 1–10000. Pacchetti interrogati; gli altri finiscono negli avvisi |
| `max_details` | intero | 100 | 1–500. Vulnerabilità di cui leggere i dettagli; le altre restano `medium` |
| `timeout_ms` | intero | 120000 | 1–120000. Limita l'intera esecuzione |

I valori fuori scala vengono rifiutati, non ridotti.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `packages` | `any` | Obbligatorio. L'uscita `packages` di `package-inventory`, o una lista di `{name, version, ecosystem}` |
| uscita `vulns` | `any` | Una riga per vulnerabilità e pacchetto: `asset`, `ecosystem`, `name`, `version`, `id`, `severity`, `fixed`, `summary`, `score` |
| uscita `summary` | `any` | `queried`, `skipped`, `warnings`, `vulns`, `details` |
| uscita `findings` | `findings` | Una vulnerabilità per pacchetto |

L'uscita di `package-inventory` ha la forma
`{"manager": "dpkg", "packages": [{"name": "openssl", "version": "3.0.11-1~deb12u1"}]}`:
l'ecosistema si ricava dal gestore (`dpkg` → `Debian`, `apk` → `Alpine`),
salvo che lo indichi `ecosystem`. Nella lista, ogni riga può avere `asset` o
`host` facoltativi.

Righe senza nome, versione o ecosistema vengono saltate e riportate in
`summary.skipped`. I doppioni vengono interrogati una volta sola.

La UI è una tabella con le colonne `ecosystem`, `name`, `version`, `id`,
`severity`, `fixed`, `summary`.

## Finding

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `package-vuln` | `<ecosistema>/<nome>/<id>`, es. `Debian:12/openssl/DSA-5000-1` | dall'advisory o dal CVSS, vedi sotto | La versione installata del pacchetto è colpita dalla vulnerabilità |
| `package-vuln` | come sopra | `medium` | Gravità non nota, o dettagli non letti (oltre `max_details`) |

La gravità si prende, nell'ordine:

1. `database_specific.severity` dell'advisory (GHSA: `LOW`, `MODERATE`,
   `HIGH`, `CRITICAL`);
2. `severity` in `ecosystem_specific` o `database_specific` del pacchetto
   colpito (Ubuntu e simili; `negligible` e `unimportant` diventano `info`);
3. il punteggio CVSS v3 calcolato dal vettore `CVSS_V3`, con le fasce
   standard (OSV riporta il vettore, non il numero);
4. altrimenti `medium`.

- `title`: `<nome> <versione>: <id> — <summary>`
- `detail`: summary e details troncati, più "Corretta in: ..." con le
  versioni `fixed` degli intervalli del pacchetto
- `references`: la pagina osv.dev e fino a 5 riferimenti
- `evidence`: `ecosystem`, `package`, `version`, `severity_source`, `cvss`,
  `cvss_v3`/`cvss_v4` (vettori), `aliases`, `fixed`, `modified`.
  `details: false` se i dettagli non sono stati letti

Quando l'ID finisce con una CVE (`Debian:12/openssl/CVE-2024-0727`),
[kev-check](kev-check.md) ed [epss-score](epss-score.md) lo arricchiscono.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Pacchetti vulnerabili di un server Debian 12

```json
{"asset": "web01.example.com", "ecosystem": "Debian:12"}
```

Con la release indicata il confronto è preciso (con il solo `Debian`
dedotto da `dpkg` OSV confronta con tutte le release). `asset` dà un nome
all'host nei finding: senza, si userebbe l'hostname della macchina su cui
gira il plugin. La tabella ha una riga per vulnerabilità e pacchetto, con la
versione che la corregge.

```
package-inventory ──packages──▶ osv-lookup ──findings──▶ kev-check ──findings──▶ epss-score ──findings──▶ markdown-report
```

### Server Alpine con molti pacchetti

```json
{"asset": "192.0.2.30", "ecosystem": "Alpine:v3.20", "max_packages": 5000, "max_details": 300}
```

Per un'immagine grande: con tetti più alti più vulnerabilità hanno la
gravità vera invece di `medium`. Gli avvisi in `summary.warnings` dicono se
un tetto è stato raggiunto. Ogni dettaglio è una richiesta: 300 dettagli
richiedono più tempo, il timeout resta di 2 minuti.

```
package-inventory ──packages──▶ osv-lookup ──findings──▶ finding-filter ──kept──▶ notify
```

### Dipendenze di un progetto da un CSV

```json
{"asset": "app.example.com", "max_details": 200}
```

Un nodo [csv](../PLUGINS.md) in modo `table` con colonne `name`, `version`
ed `ecosystem` manda l'elenco intero in un colpo: si controllano le
dipendenze di un'applicazione senza installarla.

```
csv (mode: table) ──out──▶ osv-lookup ──findings──▶ markdown-report
```

Testo del CSV d'esempio:

```
name,version,ecosystem
requests,2.25.0,PyPI
lodash,4.17.15,npm
```

## Limiti

- **Ecosistema delle distribuzioni**: per Debian e Alpine OSV distingue le
  release (`Debian:12`, `Alpine:v3.20`). Con il solo `Debian` dedotto da
  `dpkg` la corrispondenza può essere imprecisa: conviene indicare
  `ecosystem` con la release.
- **Nomi dei pacchetti**: `dpkg-query` riporta i pacchetti binari
  (`libssl3`), mentre gli advisory Debian sono per pacchetto sorgente
  (`openssl`). I pacchetti binari con un nome diverso dal sorgente non
  vengono trovati. È il limite principale con `package-inventory`.
- Si legge una sola pagina per pacchetto: se OSV indica `next_page_token`,
  un avviso lo segnala.
- Risposte di al massimo 16 MiB (querybatch) e 2 MiB (dettaglio).
- Il CVSS v4 non viene calcolato: il vettore resta nell'evidence.
- Se la querybatch fallisce il nodo fallisce; un dettaglio non letto diventa
  solo un avviso.

## Sicurezza

- Non contatta gli asset. A OSV arrivano nome, versione ed ecosistema dei
  pacchetti, mai l'asset: l'inventario dice comunque cosa è installato,
  quindi va considerato prima di usarlo su sistemi riservati.
- Nessuna chiave. Le richieste passano da `netguard`.
- `OSV_LOOKUP_API_URL` sostituisce la URL dell'API ed esiste per i test: non
  è nella config del nodo, dove permetterebbe di mandare l'inventario
  altrove.

## Plugin collegati

- [package-inventory](package-inventory.md): l'inventario dei pacchetti
  installati.
- [sbom-import](sbom-import.md): l'inventario da una SBOM CycloneDX o SPDX,
  nella stessa forma.
- [container-scan](container-scan.md): le vulnerabilità di un'immagine
  container analizzata con trivy, con lo stesso kind `package-vuln`.
- [kev-check](kev-check.md), [epss-score](epss-score.md): arricchiscono le
  vulnerabilità con un ID CVE.
- [cve-lookup](cve-lookup.md): le CVE dei servizi di rete, da prodotto e
  versione.
- [finding-filter](finding-filter.md), [markdown-report](markdown-report.md):
  per filtrare i finding e farne un report.
