# package-inventory

Categoria `inventory`, binario `package-inventory` (`plugins/package_inventory`),
runtime subprocess. Richiede `dpkg-query` (Debian, Ubuntu) o `apk` (Alpine)
nell'ambiente in cui gira il plugin.

## Cosa fa

Elenca i pacchetti di sistema installati, con nome e versione. È la base
dell'analisi delle vulnerabilità dei pacchetti: sapere quale versione di
quale pacchetto è presente permette, a valle, di confrontarla con gli
advisory noti ([osv-lookup](osv-lookup.md)).

Legge i pacchetti della macchina **su cui gira il plugin**: l'host dello
scanner, oppure il rootfs del plugin se gira in un rootfs isolato. Non
interroga sistemi remoti.

Usa solo comandi di interrogazione:

- `dpkg-query -W -f='${Package}\t${Version}\n'`: nome e versione separati da
  tab;
- `apk info -v`: righe `<nome>-<versione>-r<release>`, da cui la versione si
  ricava dalla coda (`ca-certificates-bundle-20240705-r0` →
  `ca-certificates-bundle`, `20240705-r0`).

Il plugin è di sola lettura: non installa e non rimuove pacchetti.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `manager` | `auto` \| `dpkg` \| `apk` | `auto` | Gestore di pacchetti. `auto` usa `dpkg-query` se c'è, altrimenti `apk` |
| `filter` | stringa | — | Tiene solo i pacchetti il cui nome contiene il testo, senza distinguere maiuscole |

Un gestore diverso da questi fa fallire il nodo, come l'assenza di
`dpkg-query` e `apk` con `auto`.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| uscita `packages` | `inventory` | `{"manager": "dpkg", "packages": [{"name": "openssl", "version": "3.0.15-1~deb12u1"}]}` |
| uscita `count` | `number` | Numero di pacchetti trovati (dopo il filtro) |

Nessun ingresso. La UI è una tabella con le colonne `name` e `version`.

Il campo `manager` dell'uscita serve a `osv-lookup` per dedurre l'ecosistema
(`dpkg` → `Debian`, `apk` → `Alpine`).

## Finding

Nessuno: l'inventario è un dato, non un problema. I finding vengono da
`osv-lookup`.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Inventario completo per la ricerca di vulnerabilità

```json
{"manager": "auto"}
```

Riconosce da solo il gestore ed elenca tutto ciò che è installato. Collegata
a `osv-lookup`, l'uscita `packages` diventa l'elenco delle vulnerabilità
note; conviene indicare in `osv-lookup` la release (`ecosystem: Debian:12`)
e il nome dell'host (`asset`).

```
package-inventory ──packages──▶ osv-lookup ──findings──▶ kev-check ──findings──▶ markdown-report
```

### Solo i pacchetti di OpenSSL

```json
{"filter": "ssl"}
```

Con `ssl` restano `openssl` e le librerie `libssl3`, `libssl-dev`... Utile
per verificare in fretta una versione dopo un advisory. Il filtro guarda il
nome del pacchetto installato: `openssl` da solo escluderebbe `libssl3`, che
è dove sta la libreria.

```
package-inventory ──packages──▶ osv-lookup ──findings──▶ notify
```

### Immagine Alpine con apk

```json
{"manager": "apk"}
```

Forza `apk` invece del rilevamento automatico, che con entrambi i gestori
presenti sceglierebbe `dpkg`. Le versioni escono nella forma di apk
(`3.3.2-r0`) e `osv-lookup` le confronta con l'ecosistema `Alpine` (meglio
`Alpine:v3.20` con la release, indicata in `osv-lookup`).

```
package-inventory ──packages──▶ osv-lookup ──findings──▶ finding-filter ──kept──▶ markdown-report
```

## Limiti

- Solo `dpkg` e `apk`: niente `rpm` (RHEL, Fedora, SUSE), Homebrew, pacchetti
  di linguaggio (pip, npm) o binari installati a mano. Per le dipendenze di
  un'applicazione si può dare a `osv-lookup` una lista da un `csv`.
- Riporta i pacchetti **binari** (`libssl3`), non i sorgenti (`openssl`):
  gli advisory Debian sono per pacchetto sorgente, e `osv-lookup` non trova
  quelli con nome diverso.
- Non riporta l'architettura né lo stato del pacchetto: con `dpkg`, anche un
  pacchetto rimosso ma con la configurazione rimasta compare nell'elenco.
- In un rootfs isolato vede i pacchetti del rootfs, non dell'host: per
  inventariare l'host il plugin deve girare fuori da un rootfs.

## Sicurezza

- Sola lettura: nessuna installazione o rimozione, e nessuna rete.
- Non accetta comandi né argomenti dalla config: `manager` sceglie fra due
  comandi fissi.
- L'inventario dice cosa è installato e in che versione: è un'informazione
  utile anche a un attaccante, da trattare come dato riservato.

## Plugin collegati

- [osv-lookup](osv-lookup.md): cerca le vulnerabilità dei pacchetti
  elencati.
- [kev-check](kev-check.md), [epss-score](epss-score.md): arricchiscono le
  vulnerabilità con un ID CVE.
- [import-inventory](import-inventory.md): l'altro plugin di inventario, per
  il baseline delle porte attese.
