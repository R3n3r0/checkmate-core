# ntp-check

Categoria `scan`, binario `ntp-check` (`plugins/ntpcheck`), runtime
subprocess. Non richiede comandi di sistema (niente `ntpq` o `ntpdc`): i
pacchetti NTP sono costruiti nel plugin, basta un rootfs base.

Serve a sapere se un server NTP raggiungibile può essere usato come
amplificatore per attacchi DDoS, o se rivela a chiunque versione e sistema
operativo. Riporta anche lo scarto dell'orologio.

## Cosa verifica

Interroga il server su UDP 123 con tre richieste.

1. **Query client (mode 3).** Offset dell'orologio, ritardo, stratum,
   riferimento, root delay e dispersion. Con stratum 0 il plugin riporta il
   codice kiss-o'-death (`RATE`, `DENY`…).
2. **READVAR (mode 6).** Una query di controllo. Se il server risponde,
   rivela versione di ntpd, sistema operativo, processore e stato:
   information disclosure.
3. **MON_GETLIST (mode 7, "monlist").** Se il server risponde, restituisce
   fino a 600 indirizzi di client in cambio di un pacchetto di 48 byte: è un
   amplificatore DDoS (CVE-2013-5211). Si manda **una sola richiesta, senza
   ritentativi**. La risposta si legge per al massimo 20 pacchetti o 16 KiB,
   e la lettura si chiude 500 ms dopo l'ultimo pacchetto.

Il socket UDP passa dal Dialer di `netguard`, che controlla l'indirizzo
risolto anche per `udp`. L'intera esecuzione non supera 2 minuti.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `host` | stringa | — | IP o hostname. Vuoto = preso dalla porta `host` |
| `host_path` | stringa | — | Campo da cui leggere l'host se in ingresso arriva un oggetto |
| `port` | intero | 123 | Porta UDP, 1–65535 |
| `timeout_ms` | intero | 2000 | Per richiesta, massimo 5000 |
| `retries` | intero | 1 | Ritentativi della query client e della READVAR, 0–2. La monlist non si ritenta mai |
| `skip_mode6` | booleano | false | Non manda la READVAR |
| `skip_monlist` | booleano | false | Non manda la MON_GETLIST |
| `assume_clean_on_silence` | booleano | false | Se il server non risponde a nulla, emette comunque una lista vuota e chiude i finding aperti. Vedi sotto |

Campi sconosciuti e valori fuori scala vengono rifiutati con un errore.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `host` | `any` | Host da verificare (stringa o oggetto, vedi `host_path`) |
| uscita `result` | `ntpresult` | `host`, `port`, `responded`, `port_closed`, `client` (`version`, `stratum`, `leap`, `refid` o `kiss_code`, `offset_ms`, `delay_ms`, `root_delay_ms`, `root_dispersion_ms`, `precision`), `mode6` (`answered`, `error`, `variables`, `count`), `monlist` (`answered`, `enabled`, `error_code`, `packets`, `bytes`, `entries`, `amplification`, `truncated`) |
| uscita `findings` | `findings` | Finding `ntp`, vedi sotto. Può mancare, vedi "Quando l'uscita findings manca" |

La UI mostra una tabella `check`, `value`, `severity`.

## Finding

Asset: l'host. `port` e `protocol` = `udp`.

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `ntp` | `mode6-readvar` | `low` | La READVAR riceve una risposta senza bit d'errore. L'evidence contiene `version`, `system`, `processor`, `stratum`, `refid`, `leap`, `peer` (quelle presenti) e il numero di variabili |
| `ntp` | `mode7-monlist` | `high` | La MON_GETLIST riceve una risposta con codice 0, o 4 (`INFO_ERR_NODATA`: funzione attiva, lista ancora vuota). L'evidence contiene pacchetti, byte, voci e fattore di amplificazione (byte ricevuti / 48) |

Una risposta con codice d'errore (es. 1, `INFO_ERR_IMPL`) vuol dire monlist
non disponibile: nessun finding.

### Quando l'uscita findings manca

UDP non distingue un host spento da un servizio che tace. Per questo:

- se almeno una delle tre richieste riceve risposta, o il sistema segnala la
  porta chiusa (ICMP port unreachable), il controllo è fatto: `findings` è
  emessa, anche vuota. Il caso tipico: il server risponde alla query client e
  tace su mode 6 e 7, come con `restrict default noquery`. Quel silenzio
  chiude correttamente i finding;
- se non risponde nulla, `findings` **non** è emessa;
- con `assume_clean_on_silence: true` anche il silenzio totale chiude i
  finding aperti.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Server NTP raggiungibile da Internet

```json
{"host": "203.0.113.5"}
```

Le tre richieste con i valori di default su un indirizzo pubblico. Una
monlist attiva dà un finding `high` (amplificatore DDoS), una READVAR che
risponde un finding `low`; la tabella riporta anche offset e stratum.
[finding-filter](finding-filter.md) lascia passare solo ciò che merita un
avviso, `notify` lo consegna.

```
ntp-check ──findings──▶ finding-filter ──kept──▶ notify
```

### Solo l'orologio, senza query di controllo

```json
{"host": "ntp.example.com", "skip_mode6": true, "skip_monlist": true}
```

Manda solo la query client: per verificare offset e stratum di un server di
cui ti fidi, senza le richieste di controllo che finiscono nei suoi log. Non
produce finding: l'uscita `findings` è vuota se il server risponde, e
[markdown-report](markdown-report.md) può comunque riassumere il risultato
insieme ad altri nodi.

```
ntp-check ──findings──▶ markdown-report
```

### Amplificatori NTP in un elenco di indirizzi

```json
{"host_path": "ip", "timeout_ms": 1500, "retries": 0}
```

Un nodo [csv](../PLUGINS.md) con colonna `ip` itera riga per riga. Timeout
breve e nessun ritentativo tengono rapido il giro sugli indirizzi che
tacciono (al massimo tre richieste da 1,5 secondi ciascuna più la lettura
della monlist). `collect` raccoglie i finding e
[markdown-report](markdown-report.md) ne fa un report unico.

```
csv (ip) ──out──▶ ntp-check ──findings──▶ collect ──▶ markdown-report
```

### Server NTP interno che deve smettere di rispondere

```json
{"host": "198.51.100.123", "retries": 2, "assume_clean_on_silence": true}
```

Dopo aver chiuso mode 6 e 7 (`restrict default noquery`, o un filtro sulla
porta) il server può tacere del tutto verso lo scanner, e senza l'opzione i
finding resterebbero aperti per sempre. Con `assume_clean_on_silence` il
silenzio li chiude; i due ritentativi riducono i falsi "puliti" dovuti a un
pacchetto perso. Da usare solo se l'host è sicuramente acceso.

```
ntp-check ──findings──▶ risk-score ──▶ markdown-report
```

## Limiti

- La monlist si prova solo con l'implementazione `IMPL_XNTPD` (3) e la
  richiesta `MON_GETLIST_1`, come fa `ntpdc`. Un ntpd molto vecchio che
  risponde solo a `IMPL_XNTPD_OLD` non viene visto.
- La READVAR si legge per al massimo 16 frammenti e 16 KiB di dati, e se ne
  contano al massimo 100 variabili. I frammenti fuori ordine si riassemblano
  per offset.
- L'offset misura l'orologio dello scanner contro quello del server: è utile
  solo se l'orologio dello scanner è sincronizzato. Non produce finding.
- Datagrammi letti fino a 2048 byte.
- Su alcuni sistemi l'ICMP port unreachable non arriva al socket: una porta
  chiusa sembra allora silenzio.

## Sicurezza

- Tre richieste di sola lettura: mai comandi di configurazione (`:config`,
  mode 6 write, mode 7 diversi da `MON_GETLIST`).
- La monlist parte una sola volta per esecuzione e la risposta si legge con
  un tetto di pacchetti e byte: lo scanner non diventa a sua volta un bersaglio
  dell'amplificazione.
- Il socket UDP passa da `netguard`: metadata cloud e link-local sono sempre
  bloccati, le reti private con `NETGUARD_BLOCK_PRIVATE=1` (da elencare in
  `PLUGIN_ENV_ALLOW`). Nessun'altra variabile d'ambiente.

## Plugin collegati

- [snmp-check](snmp-check.md): l'altro servizio UDP spesso esposto per
  errore sugli apparati di rete.
- [port-scan](port-scan.md), [shodan-host](shodan-host.md): per trovare gli
  host da controllare.
- [risk-score](risk-score.md), [finding-filter](finding-filter.md),
  [remediation-advisor](remediation-advisor.md): per ordinare, filtrare e
  correggere i finding.
