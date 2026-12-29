# kev-check

Categoria `scan`, binario `kev-check` (`plugins/kevcheck`), runtime subprocess.
Non richiede comandi di sistema né chiavi: basta un rootfs base e l'accesso
HTTPS al sito della CISA.

Confronta i finding CVE arrivati da monte con il catalogo **Known Exploited
Vulnerabilities** della CISA
(`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`).
Una CVE nel catalogo è sfruttata attivamente: il finding sale a `critical` e
riceve in evidence le date e l'azione richiesta dalla CISA.

È un plugin di **arricchimento**: non produce finding propri, rimette a valle
quelli che riceve. Le regole comuni ai plugin di arricchimento (`kev-check`,
`epss-score`, `dnsbl-check`, `asn-lookup`, `threat-intel`, `shodan-host`)
sono in [Passaggio dei finding e proprietà](#passaggio-dei-finding-e-proprietà);
le altre schede rimandano qui.

## Quali finding riguarda

- `kind: cve` con key in forma canonica `CVE-AAAA-NNNN` (cve-lookup,
  shodan-host);
- `kind: package-vuln` la cui key finisce con un ID CVE
  (`Debian/openssl/CVE-2024-0727`, da osv-lookup). Gli ID GHSA, OSV e simili
  non sono nel KEV e non vengono toccati;
- `kind: scanner-vuln`, `vendor-advisory` e `ssvc`: la key se è una CVE, poi
  le CVE della lista `evidence.cves` (al massimo 50). Basta che una sia nel
  catalogo; in evidence `kev` descrive quella usata in campagne ransomware,
  se c'è, altrimenti la prima, e con più CVE aggiunge `cveID` (quella
  descritta) e `cves` (tutte quelle nel KEV).

Tutti gli altri finding passano invariati. La regola è
[nel catalogo dei kind](../plugin-dev/03-findings.md#le-cve-di-un-finding).

## Ingresso

| Porta | Tipo | Contenuto |
|---|---|---|
| `findings` | `findings` | La lista dei finding da arricchire (obbligatoria). Accetta anche l'uscita di `collect` (lista di liste) |

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `severity` | `critical` \| `high` \| `medium` \| `low` \| `info` | `critical` | Gravità **minima** delle CVE nel KEV. Non abbassa mai quella in ingresso |
| `cache_ttl_minutes` | intero | 360 | 1–1440. Validità della copia del catalogo in memoria |
| `timeout_ms` | intero | 120000 | Massimo 120000 |

## Uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| `findings` | `findings` | **Tutti** i finding in ingresso; quelli nel KEV arricchiti. Assente se il catalogo non è disponibile |
| `matched` | `findings` | Solo i finding nel KEV. Assente se non ce ne sono |
| `unchecked` | `findings` | I finding in ingresso invariati, solo quando `findings` manca |
| `result` | `any` | Una riga per finding nel KEV: `asset`, `cve`, `severity`, `date_added`, `due_date`, `ransomware`, `vendor`, `product`, `kind`, `key` |
| `summary` | `any` | `input`, `discarded`, `cves`, `matched`, `catalog_version`, `catalog_date`, `catalog_entries`, `source_ok`, `warnings` |

La UI mostra la tabella di `result`.

## Arricchimento

Un finding nel KEV esce con:

- la stessa `asset`, `kind`, `key`, quindi la stessa impronta, e lo stesso
  `title`, `port`, `protocol`;
- `severity` = la più alta fra quella in ingresso e `severity` della config;
- `evidence.kev`: `dateAdded`, `dueDate`, `knownRansomwareCampaignUse`
  (`Known`/`Unknown`), `requiredAction` (troncata a 500 caratteri),
  `vulnerabilityName`, `vendorProject`, `product`, `catalogVersion`. Le altre
  chiavi di `evidence` restano;
- `references`: si aggiungono la pagina del catalogo e fino a tre URL dalle
  note della CISA, senza doppioni, al massimo 15 in tutto.

## Catalogo e cache

Il catalogo (circa 1,5 MB, poco più di mille voci) si scarica solo se in
ingresso c'è almeno una CVE, e resta in memoria per `cache_ttl_minutes`: il
processo subprocess serve più esecuzioni. Tetti: 32 MiB di risposta e 100000
voci, oltre il catalogo è rifiutato. Le voci senza un `cveID` valido sono
ignorate.

Se l'aggiornamento fallisce e c'è una copia in memoria di meno di 7 giorni,
il plugin usa quella e lo segnala in `summary.warnings`. Altrimenti il
controllo non è fatto: niente `findings`, finding invariati su `unchecked`.

`KEV_CHECK_URL` sostituisce la URL del catalogo. Esiste per i test: non è
nella config del nodo.

## Passaggio dei finding e proprietà

Questa sezione vale per tutti i plugin di arricchimento.

**Scelta: tutti i finding in ingresso escono su `findings`**, arricchiti o
invariati, con la stessa impronta. I finding propri del plugin (per
`dnsbl-check`, `asn-lookup`, `threat-intel`, `shodan-host`) si aggiungono.

**Quando `findings` esce.** Solo se

1. la porta d'ingresso `findings` ha portato un valore (o, per i plugin che
   le accettano, è arrivata la porta `assets`), e
2. la fonte di intel ha risposto per **tutti** gli elementi da controllare.

Se la fonte non risponde, anche solo per un blocco, una lista o un asset,
`findings` manca, l'host non risolve nulla e i finding in ingresso escono
invariati su `unchecked`.

**Perché.** Per l'host un nodo che emette `findings` "ha guardato", e a
fine run risolve i finding aperti di cui quel nodo è proprietario se non li
ha riportati. Il proprietario è il nodo che ha prodotto la versione
salvata: a parità di impronta l'host tiene la gravità più alta, e a parità
di gravità la versione del nodo eseguito prima, cioè quello a monte. Le
evidenze e i riferimenti delle due versioni si uniscono comunque: `kev` resta
salvato anche su una CVE che era già `critical`.

- Con il passaggio di tutto, l'insieme dei finding dell'arricchitore è
  uguale a quello del nodo a monte. Un finding manca all'uscita
  dell'arricchitore solo se manca a quella del nodo a monte, cioè se è
  davvero sparito. Che il proprietario sia l'uno o l'altro, l'esito della
  risoluzione è lo stesso.
- L'arricchitore diventa proprietario solo dei finding a cui alza la
  gravità. Non "prende" gli altri.
- Il nodo a monte emette `findings` solo se ha guardato. Senza quel valore
  la porta non spara e l'arricchitore non parte. Il segnale "ho guardato"
  passa quindi lungo la catena: l'arricchitore non può dichiarare di aver
  guardato al posto di un nodo a monte che non l'ha fatto.
- Le catene si compongono: `cve-lookup → kev-check → epss-score → notify`
  vede tutti i finding in ogni passaggio.

L'alternativa scartata è emettere solo i finding toccati. È altrettanto
sicura per la risoluzione, ma spezza le catene: `epss-score` dopo
`kev-check` vedrebbe solo le CVE del KEV. Per avere solo i toccati c'è la
porta `matched`, che l'host non raccoglie: si chiama diversamente da
`findings`.

**Limiti, dovuti al comportamento dell'host:**

- **A parità di gravità vince la versione del nodo a monte.** Se una CVE è
  già `critical` per il CVSS, l'evidence `kev` è nell'uscita del nodo e
  arriva ai nodi a valle (notify), ma non nel finding salvato. Si salva solo
  quando la gravità sale.
- **Fonte giù dopo un rialzo.** Se un run alza una CVE a `critical` e in un
  run successivo il catalogo non è disponibile, la CVE torna alla gravità di
  `cve-lookup`. Risulta "cambiata", non risolta, e torna `critical` al run
  dopo. Per evitarlo, collegare `unchecked` non serve: serve che la fonte
  risponda. La copia in cache di 7 giorni copre i guasti brevi.
- **Collegare `findings` direttamente.** Fra il nodo che produce i finding e
  l'arricchitore non vanno messi nodi che emettono un valore anche quando il
  nodo a monte non ha emesso `findings` (per esempio un `constant` o un
  `merge` con un altro ramo). L'arricchitore partirebbe e dichiarerebbe di
  aver guardato.

**Fonte giù senza perdere i dati a valle.** Un ingresso accetta un solo
collegamento: la console non ne permette un secondo, e il motore terrebbe
solo l'ultimo. Per non fermare la catena quando il KEV non risponde, si
collega `unchecked` a un ramo separato, per esempio un secondo `epss-score` o
un `notify` che avvisa che il controllo non è stato fatto:

```
cve-lookup ─findings─▶ kev-check ─findings──▶ epss-score ─▶ notify
                                  └unchecked─▶ notify ("KEV non raggiungibile")
```

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### CVE sfruttate attivamente fra quelle trovate

```json
{}
```

La config di default basta: le CVE nel catalogo salgono a `critical`. Tutti
i finding passano a valle, la tabella mostra solo quelli nel KEV.

```
nmap-scan (detect_versions) ──result──▶ cve-lookup ──findings──▶ kev-check ──findings──▶ epss-score ──findings──▶ markdown-report
```

- [cve-lookup](cve-lookup.md) produce le CVE con la gravità del CVSS;
- `kev-check` alza a `critical` quelle sfruttate attivamente;
- [epss-score](epss-score.md) aggiunge la probabilità di sfruttamento;
- [markdown-report](markdown-report.md) riceve la lista completa e
  arricchita.

L'host salva un finding per impronta, con la versione più grave: la CVE nel
KEV risulta `critical`, con le evidence di `cve-lookup` e `kev`.

### Avviso urgente solo sulle CVE del KEV

```json
{"severity": "high"}
```

La porta `matched` porta solo i finding nel catalogo: collegata alla porta
`findings` di `notify` diventa un canale urgente separato, mentre `findings` prosegue con
la lista completa. Qui le CVE del KEV salgono ad almeno `high`: per chi
preferisce tenere `critical` solo per il CVSS.

```
cve-lookup ──findings──▶ kev-check ──findings──▶ markdown-report
                                    └─matched──▶ notify (porta findings, canale urgente)
```

### Pacchetti vulnerabili sfruttati attivamente

```json
{"cache_ttl_minutes": 720, "timeout_ms": 60000}
```

Dopo [osv-lookup](osv-lookup.md) vengono controllati i finding
`package-vuln` la cui chiave finisce con un ID CVE
(`Debian:12/openssl/CVE-2024-0727`); gli advisory GHSA, DSA e simili passano
invariati. Con un run ogni ora, una cache di 12 ore evita di riscaricare il
catalogo a ogni esecuzione.

```
package-inventory ──packages──▶ osv-lookup ──findings──▶ kev-check ──findings──▶ markdown-report
```

## Limiti

- Il catalogo non dice se la CVE è sfruttabile sulla configurazione
  specifica: vale quanto vale il finding a monte (per `cve-lookup`, la
  corrispondenza del CPE).
- `dueDate` è la scadenza per le agenzie federali USA (BOD 22-01), non un
  obbligo per altri.
- Riconosce solo gli ID CVE in forma canonica: le vulnerabilità note solo
  con altri identificativi non vengono confrontate.

## Sicurezza

- Non contatta gli asset e non invia dati: scarica solo il catalogo pubblico
  della CISA, senza parametri.
- La richiesta passa da `netguard`. La URL del catalogo non è configurabile
  dal nodo.
- I testi del catalogo copiati in evidence sono troncati (azione richiesta a
  500 caratteri, nome a 200).

## Plugin collegati

- [cve-lookup](cve-lookup.md), [osv-lookup](osv-lookup.md),
  [shodan-host](shodan-host.md): le sorgenti dei finding CVE.
- [epss-score](epss-score.md): l'altro arricchimento sulle CVE, da mettere
  in catena.
- [risk-score](risk-score.md): usa KEV ed EPSS per ordinare i finding.
- [markdown-report](markdown-report.md), [notify](notify.md): report e avvisi.
