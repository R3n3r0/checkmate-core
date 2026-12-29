# nmap-scan

Categoria `scan`, binario `nmap-scan` (`plugins/nmapscan`), runtime subprocess.
Richiede `nmap` nel rootfs del plugin (`Requires: nmap`): nulla viene
installato sull'host. Il rootfs si prepara con
`make rootfs NAME=nmap-scan CMDS=nmap`; senza nmap il plugin non viene
caricato.

## Cosa fa

Esegue nmap su un host e ne interpreta l'output XML. Rispetto a
[port-scan](port-scan.md) porta nel flow, per ogni porta aperta, il servizio,
il prodotto, la versione e i CPE riconosciuti da nmap: è il dato che
[cve-lookup](cve-lookup.md) usa per cercare le CVE.

La riga di comando è costruita solo da opzioni tipizzate e valori validati,
senza testo libero:

```
nmap -sT -oX - -T<timing> [-Pn] [-p <porte> | -p-] [-sV [--version-intensity N]] [-O] [-6] -- <host>
```

- `-sT` (TCP connect) e non `-sS`: il SYN scan vuole socket raw, che nel
  rootfs isolato non ci sono.
- `--` chiude le opzioni: l'host non può essere letto come un flag.
- `-6` si aggiunge da solo quando il bersaglio è un indirizzo o un CIDR IPv6.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `host` | stringa | — | IP, hostname, CIDR o range di ottetti (`192.0.2.1-20`). Al massimo 65536 indirizzi (/16 IPv4, /112 IPv6). Vuoto = dal nodo a monte |
| `host_path` | stringa | — | Campo da cui leggere l'host se in ingresso arriva un oggetto |
| `ports` | stringa | le 1000 porte più comuni di nmap | Sintassi nmap: `22,80,443`, `1-1024`. Ammessi solo cifre, `,`, `-`, `:`, `T`, `U` |
| `all_ports` | booleano | `false` | `-p-`: tutte le 65535 porte. Vince su `ports`. Lento |
| `detect_versions` | booleano | `true` nel modulo, `false` se assente | `-sV`: è ciò che riempie prodotto, versione e CPE |
| `version_intensity` | intero | quello di nmap (7) | `--version-intensity`, 0-9. Vale solo con `detect_versions`. 0 è molto più veloce sui servizi che nmap non riconosce |
| `detect_os` | booleano | `false` | `-O`. Richiede privilegi di rete (`PLUGIN_UID=0`), altrimenti nmap lo salta |
| `no_ping` | booleano | `true` nel modulo, `false` se assente | `-Pn`: salta la scoperta, necessario sugli host che non rispondono al ping |
| `timing` | intero | 4 | Timing template di nmap, 1-5 (`-T1` … `-T5`) |
| `timeout_ms` | intero | 120000 | Durata massima dell'intera esecuzione di nmap |

`detect_versions` e `no_ping` hanno `true` come default nello schema, quindi
il modulo della console li propone attivi; in una config scritta a mano un
campo assente vale `false`. Negli esempi sono sempre espliciti.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `host` | `any` | Host da scansionare (stringa o oggetto, vedi `host_path`) |
| uscita `result` | `scanresult` | `host`, `hostname`, `state` (`up`/`down`), `open`, `open_csv`, `closed`, `services`, `services_csv`, `os`, `os_accuracy`, `duration_ms`, `warning`, `detail` |
| uscita `services` | `any` | Una riga per porta aperta: `port`, `protocol`, `state`, `service`, `product`, `version`, `banner` (prodotto + versione), `extra_info`, `tunnel`, `cpe` |
| uscita `open_ports` | `portlist` | Solo le porte aperte |
| uscita `findings` | `findings` | Un finding `open-port` per porta aperta |

Le chiavi `host`, `open`, `open_csv`, `closed` coincidono con quelle di
port-scan. `services_csv` riassume i servizi in una cella
(`22:OpenSSH 9.2p1,443:nginx 1.24.0`), confrontabile con un CSV di attesi.

Se nmap esce con errore ma produce un XML valido (host giù, nome non
risolto) il nodo non fallisce: `result` riporta `state` e `warning`. L'uscita
`findings` è emessa solo se l'host risulta `up`: un host giù non vuol dire
che le porte si sono chiuse.

La UI è una tabella con `port`, `state`, `service`, `product`, `version`.

## Finding

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `open-port` | `<protocollo>/<porta>` (es. `tcp/22`) | `info` | Porta aperta. Titolo con servizio e versione; evidence `service`, `product`, `version`, `extra_info`, `tunnel`, `cpe` |

Asset: l'indirizzo visto da nmap. La Key non contiene la versione: un
aggiornamento del servizio risulta come finding modificato, non come una
porta chiusa e una aperta. È la stessa Key di port-scan.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Servizi e versioni di un server, con le CVE note

```json
{"host": "192.0.2.20", "detect_versions": true, "no_ping": true}
```

Le 1000 porte più comuni con rilevamento delle versioni. Il `result` va a
[cve-lookup](cve-lookup.md), che legge i CPE; [finding-filter](finding-filter.md)
lascia passare solo le CVE gravi e `notify` le consegna.

```
nmap-scan ──result──▶ cve-lookup ──findings──▶ finding-filter ──kept──▶ notify
```

### Scansione rapida di poche porte

```json
{"host": "app.example.com", "ports": "22,80,443,8080", "detect_versions": true,
 "version_intensity": 0, "no_ping": true, "timeout_ms": 60000}
```

Solo le porte che interessano, con intensità 0: molto più veloce sui servizi
che nmap non riconosce, a prezzo di qualche versione mancante. Adatta a un
controllo frequente. I finding vanno a [risk-score](risk-score.md) e
[remediation-advisor](remediation-advisor.md), che ne fa un piano di rimedio.

```
nmap-scan ──findings──▶ risk-score ──prioritized──▶ remediation-advisor ──report──▶ notify
```

### Tutte le porte, confrontate con l'inventario

```json
{"host": "198.51.100.7", "all_ports": true, "no_ping": true, "timing": 4, "timeout_ms": 540000}
```

Tutte le 65535 porte TCP, senza rilevamento delle versioni per restare nei
tempi: il timeout sale a 9 minuti, sotto i 10 del nodo. `open_ports` va a
[baseline-diff](baseline-diff.md) con l'inventario di
[import-inventory](import-inventory.md).

```
import-inventory ──baseline──▶ baseline-diff ◀──open_ports── nmap-scan
                                    └──drift──▶ alert ──▶ notify
```

## Limiti

- **Più host.** Con un CIDR o un range, `result` è quello del primo host
  (per compatibilità), `result.hosts` li contiene tutti e `services` raccoglie
  le porte aperte di tutti, ognuna con il suo `host`. I finding si emettono per
  ogni host attivo; un host che sparisce dalla scansione (spento o filtrato)
  vede i suoi finding `open-port` risolti, perché nmap non lo distingue da
  uno senza porte aperte. Per tenerli separati, itera sugli host con `split`
  o `csv`.
- Solo TCP: `-sT` non scansiona UDP, anche se `ports` accetta la sintassi
  `U:53`.
- `timing: 0` vale come "non indicato" e diventa 4: il ritmo paranoico `-T0`
  non si può chiedere.
- `timeout_ms` non ha un massimo proprio, ma il nodo viene comunque fermato
  dal suo timeout (10 minuti di default, `FLOW_NODE_TIMEOUT`).
- L'XML di nmap è letto fino a 64 MiB; oltre, l'esecuzione fallisce con
  l'invito a restringere bersaglio o porte.
- Il rilevamento dell'OS senza root viene saltato e `os` resta vuoto.

## Sicurezza

- Nessun argomento libero arriva alla riga di comando: niente script NSE,
  niente `-oN` o altri flag che scrivono file. L'host è validato e separato
  dalle opzioni con `--`.
- Bersagli oltre 65536 indirizzi sono rifiutati.
- nmap apre le connessioni da sé, quindi **non** passa da `netguard`: il
  plugin non blocca metadata cloud, link-local o reti private, e
  `NETGUARD_BLOCK_PRIVATE` non ha effetto. Chi può modificare il workflow
  può puntarlo su qualunque indirizzo raggiungibile dalla sandbox.
- Scansiona solo host che hai il diritto di verificare.

## Plugin collegati

- [port-scan](port-scan.md): scanner TCP senza dipendenze, stessa forma del
  risultato.
- [cve-lookup](cve-lookup.md): CVE dei CPE trovati.
- [banner-grab](banner-grab.md): legge i banner delle porte trovate.
- [risk-score](risk-score.md), [remediation-advisor](remediation-advisor.md):
  priorità e piano di rimedio.
- [baseline-diff](baseline-diff.md), [import-inventory](import-inventory.md):
  confronto con le porte attese.
