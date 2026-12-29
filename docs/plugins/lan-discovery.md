# lan-discovery

Categoria `scan`, binario `lan-discovery` (`plugins/landiscovery`), runtime
subprocess. Non richiede comandi di sistema: basta un rootfs base. Dichiara
la capability `CAP_NET_BIND_SERVICE`, che serve solo all'ascolto passivo di
NBT-NS e che l'amministratore concede al plugin, a lui solo (vedi
[Sicurezza](#sicurezza)).

## Cosa fa

Scopre i dispositivi del **segmento di rete dello scanner** con i protocolli
di scoperta che i dispositivi parlano da soli. Nessun login, nessuna
risposta falsificata. Ogni sonda apre un solo socket UDP su una porta
effimera, scrive a ogni bersaglio al `rate` configurato e raccoglie le
risposte per `timeout_ms`; chi non risponde riceve `retries` nuovi tentativi.
Si accettano solo datagrammi da indirizzi fra i bersagli.

- **NBNS NBSTAT** (RFC 1002) in unicast su udp/137: nome NetBIOS, gruppo di
  lavoro o dominio, ruoli (`file-server`, `domain-controller`,
  `master-browser`) e MAC. I nomi con suffisso 0x03 diversi da quello della
  macchina sono gli utenti collegati: il plugin non li legge.
- **mDNS/DNS-SD** (RFC 6762, 6763) in unicast su udp/5353, come «legacy
  unicast query»: prima i tipi di servizio (`_services._dns-sd._udp.local`)
  e il nome `.local` dell'indirizzo, poi, solo a chi ha risposto, le istanze
  di ogni tipo con porta (SRV), TXT e indirizzo.
- **SSDP** (UPnP 1.1) con un M-SEARCH unicast su udp/1900, `ST: ssdp:all`.
  Con `upnp_description` il plugin scarica il descrittore XML indicato da
  `LOCATION`, **solo se punta all'IP che ha risposto** (http o https, nessun
  redirect seguito, al massimo 256 KiB): tipo di dispositivo, produttore,
  modello, servizi. Nessuna azione SOAP: niente `AddPortMapping` né
  `GetExternalIPAddress`.
- **WS-Discovery** con un Probe unicast su udp/3702: tipi (stampante,
  telecamera ONVIF, computer Windows), scope e XAddrs. Le XAddrs non si
  contattano.

Con **`passive`** il plugin ascolta, in parallelo alle sonde e per
`passive_seconds`, le query di risoluzione dei nomi che gli host del
segmento mandano:

- **LLMNR** (RFC 4795) sul gruppo 224.0.0.252, porta 5355;
- **NBT-NS** in broadcast sulla porta 137, che vuole `CAP_NET_BIND_SERVICE`;
- **mDNS** sul gruppo 224.0.0.251, porta 5353.

Chi risolve i nomi così accetta la prima risposta che arriva: Responder e
strumenti simili rispondono al posto del server e si fanno mandare l'hash
NTLM. Il plugin **non scrive mai** sui socket d'ascolto, registra solo le
query (non le risposte) degli indirizzi in scope e, di ognuno, i primi dieci
nomi chiesti. Le query dello scanner stesso non contano.

Il **tipo stimato** di ogni dispositivo (`router`, `printer`, `camera`,
`nas`, `media`, `computer`, `unknown`) viene dai servizi annunciati: IGD per
il router, `_ipp._tcp` o `PrintDeviceType` per la stampante, ONVIF per la
telecamera. Sta solo in `devices`, per instradare con [list-ops](list-ops.md):
non entra nei finding.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `targets` | lista | — | IP, reti IPv4 fino a /22 o hostname (risolti nel primo IPv4), al massimo 64 voci e 1024 indirizzi in tutto. Vuoto = presi dalla porta `host`. Indirizzo di rete e broadcast di una rete fino a /30 si saltano |
| `host_path` | stringa | — | Campo da cui leggere l'host se in ingresso arriva un oggetto o una lista di oggetti |
| `probes` | lista | tutte | `nbns`, `mdns`, `ssdp`, `wsd`, senza ripetizioni |
| `upnp_description` | booleano | `true` | Scarica il descrittore UPnP dall'IP che ha risposto |
| `passive` | booleano | `false` | Attiva l'ascolto passivo |
| `passive_protocols` | lista | tutti | `llmnr`, `nbns`, `mdns`. Solo con `passive` |
| `passive_seconds` | intero | 60 | Durata dell'ascolto, 5–900 |
| `interface` | stringa | — | Interfaccia per l'ascolto multicast, es. `eth0`. Vuoto = quella di default |
| `rate` | intero | 100 | Datagrammi al secondo, 1–1000 |
| `retries` | intero | 1 | Nuovi invii a chi non ha risposto, 0–3 |
| `timeout_ms` | intero | 2000 | Attesa delle risposte dopo l'ultimo invio, 100–10000 |

I valori fuori scala, i campi sconosciuti, una rete più ampia di /22, gli
indirizzi IPv6 e `passive_protocols` senza `passive` vengono rifiutati con un
errore. Gli indirizzi bloccati da netguard (metadata cloud, link-local; le
reti private con `NETGUARD_BLOCK_PRIVATE=1`) si scartano con un avviso.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `host` | `any` | Bersagli: una stringa (IP, rete, hostname), una lista, un oggetto con `ip`, `host` o `address` (o `host_path`), una lista di oggetti |
| uscita `result` | `landiscovery` | `targets`, `responded`, `probes` (per sonda: `sent`, `replies`, `hosts`, `error`), `passive` (`protocols`, `seconds`, `received`, `emitters`, `out_of_scope`, `errors`), `findings_emitted`, `warnings` |
| uscita `devices` | `any` | Un oggetto per dispositivo: `ip`, `host`, `type`, `name`, `protocols`, `netbios_name`, `workgroup`, `roles`, `mac`, `mdns_hostnames`, `mdns_services`, `mdns_instances`, `ssdp`, `upnp`, `upnp_error`, `wsd`, `model`, `queries` |
| uscita `hosts` | `any` | Gli asset che hanno risposto (o mandato query), come lista di stringhe per [split](split.md) |
| uscita `services` | `any` | Una riga per servizio (`host`, `port`, `protocol`, `service`, `product`, `version`, `source`), nella forma di [banner-grab](banner-grab.md): il server SSDP (`MiniUPnPd 2.1`), il dispositivo UPnP, le istanze DNS-SD con la loro porta |
| uscita `findings` | `findings` | Finding `lan-service`, vedi sotto |

## Finding

Asset: l'IP del dispositivo, o l'hostname se è stato indicato come
bersaglio. `protocol` = `udp`, `port` quella del protocollo.

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `lan-service` | `nbns/enabled` | `low` | Risponde a NBSTAT: NetBIOS over TCP/IP è attivo e rivela nome, gruppo, ruoli e MAC (in evidence) |
| `lan-service` | `mdns/unicast-response` | `low` | Il responder mDNS risponde a query unicast da una porta qualsiasi: annuncia servizi e nomi, e oltre il segmento si presta all'amplificazione |
| `lan-service` | `ssdp/exposed` | `info` | Risponde a M-SEARCH. Server e search target in evidence |
| `lan-service` | `upnp/igd-exposed` | `medium` | Router UPnP Internet Gateway Device (dall'ST o dal descrittore): chiunque nella rete apre porte verso l'interno senza autenticazione |
| `lan-service` | `wsd/exposed` | `info` | Risponde a WS-Discovery. Tipi e scope in evidence |
| `lan-service` | `llmnr/query-emitted` | `medium` | Con `passive`: l'host ha mandato query LLMNR. Conteggio, nomi e durata dell'ascolto in evidence |
| `lan-service` | `nbns/query-emitted` | `medium` | Con `passive`: l'host ha mandato name query NBT-NS in broadcast |
| `lan-service` | `mdns/query-emitted` | `low` | Con `passive`: l'host ha mandato query mDNS |

L'uscita `findings` **non** viene emessa se:

- nessun dispositivo ha risposto a nessuna sonda (e nessuno ha mandato
  query): di solito lo scanner non è sul segmento, o un firewall lo isola;
- una sonda non ha potuto aprire il socket o inviare;
- l'ascolto passivo chiesto non è partito per un protocollo (porta 137
  senza capability, porta già in uso da avahi o nmbd, interfaccia
  inesistente) o è stato interrotto. Il `result` dice quale e perché.

Un dispositivo spento in un run in cui gli altri rispondono risulta senza
servizi, e i suoi finding si risolvono: con UDP il silenzio di un host non si
distingue da un servizio spento.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Inventario del segmento dell'ufficio

```json
{"targets": ["192.168.10.0/24"]}
```

Le quattro sonde unicast su una /24. La tabella ha una riga per dispositivo
con tipo stimato, nome NetBIOS o mDNS, protocolli e modello UPnP. I router
UPnP IGD diventano finding medium; [risk-score](risk-score.md) li ordina e
[notify](notify.md) li consegna.

```
lan-discovery ──findings──▶ risk-score ──prioritized──▶ notify
```

### Stampanti trovate e poi controllate

```json
{"targets": ["10.0.20.0/23"], "probes": ["mdns", "ssdp", "wsd"], "rate": 50}
```

`devices` elenca i dispositivi; [list-ops](list-ops.md) con `where type
equals printer` tiene le stampanti e [split](split.md) le passa una alla
volta a [printer-bmc-audit](printer-bmc-audit.md), che legge IPP e la porta
raw senza login (con `host_path` `ip`).

```
lan-discovery ──devices──▶ list-ops (where type = printer) ──▶ split ──▶ printer-bmc-audit
```

### Chi emette LLMNR e NBT-NS

```json
{"targets": ["10.1.0.0/22"], "probes": ["nbns"], "passive": true, "passive_seconds": 120}
```

Due minuti di ascolto sulla rete degli utenti, con la sola sonda NBNS. Gli
host che risolvono nomi con LLMNR o NBT-NS diventano finding medium;
[finding-correlate](finding-correlate.md) li unisce a quelli di
[smb-audit](smb-audit.md) sulla firma SMB non obbligatoria, il presupposto
del relay NTLM. L'ascolto della 137 vuole `CAP_NET_BIND_SERVICE` concessa al
plugin: senza, il `result` lo dice e l'uscita `findings` non c'è (togliere
`nbns` da `passive_protocols` per ascoltare solo LLMNR e mDNS).

```
lan-discovery (passive) ──findings──▶ finding-correlate ──▶ notify
smb-audit ──findings_b──────────────────▲
```

### Servizi del segmento verso le CVE

```json
{"targets": ["192.168.1.0/24"], "probes": ["ssdp", "mdns"], "upnp_description": true}
```

L'uscita `services` porta i server UPnP (`MiniUPnPd 2.1`, il modello del
descrittore con il suo numero) nella forma di banner-grab:
[cve-lookup](cve-lookup.md) cerca le CVE dei prodotti con versione e
[kev-check](kev-check.md) segnala quelle sfruttate.

```
lan-discovery ──services──▶ cve-lookup ──findings──▶ kev-check
```

## Limiti

- **Solo il segmento L2 dello scanner.** NBNS, mDNS e SSDP non passano i
  router; in Docker serve la rete dell'host (`network_mode: host`) o una
  macvlan sul segmento.
- Solo IPv4 nella v1. Nessuna sonda multicast attiva: si interrogano gli
  indirizzi dati, uno per uno. Il passivo è multicast e broadcast in
  ascolto, ma solo IPv4.
- Il tipo stimato è un'euristica sui servizi annunciati.
- Descrittore UPnP: si scarica il primo `LOCATION` verso l'IP che ha
  risposto; una `LOCATION` verso un altro indirizzo o un nome si ignora e
  il motivo va in `upnp_error`.
- mDNS: al massimo 16 tipi e 32 istanze per dispositivo, 8 TXT per istanza;
  16 risposte per protocollo e dispositivo; datagrammi di 9000 byte.
- Passivo: al massimo 4096 emittenti e 10 nomi per emittente e protocollo.
  Un host che in quei secondi non ha cercato nomi non risulta, anche se
  LLMNR è attivo: ascolti più lunghi danno risultati più stabili.

## Sicurezza

- Nessuna risposta falsificata, mai: sui socket d'ascolto non si scrive.
  Il plugin non è Responder.
- Nessuna azione dopo la scoperta: niente SOAP UPnP, niente richieste alle
  XAddrs WS-Discovery, niente sessioni NetBIOS.
- I nomi degli utenti collegati (suffisso NetBIOS 0x03) non si leggono: sono
  dati personali che non servono al controllo.
- Ogni datagramma passa prima da `netguard.Verifica`, il descrittore UPnP
  da `netguard.Transport`: metadata cloud e link-local sono sempre bloccati,
  le reti private con `NETGUARD_BLOCK_PRIVATE=1` (da elencare in
  `PLUGIN_ENV_ALLOW`).
- Le risposte sono ostili: tetti su byte, quantità e profondità, XML con
  `encoding/xml` (niente entità esterne), caratteri di controllo tolti.
- **Capability per singolo plugin.** Il manifest dichiara
  `Capabilities: ["CAP_NET_BIND_SERVICE"]`. Dichiarare non dà nulla:
  l'amministratore la concede con `PUT /api/plugins/:id/capabilities`
  (`{"granted":["CAP_NET_BIND_SERVICE"]}`) o dalla pagina Plugin della
  console, e l'host la applica solo a questo plugin, nel suo rootfs, legata
  al checksum del binario. In Docker il container deve avere
  `cap_add: [NET_BIND_SERVICE]` (vedi `docker-compose.yml`). Senza
  concessione le sonde attive e l'ascolto di LLMNR e mDNS funzionano lo
  stesso. Vedi [05-sandbox.md](../plugin-dev/05-sandbox.md#capability-per-plugin).

## Plugin collegati

- [printer-bmc-audit](printer-bmc-audit.md): il controllo delle stampanti e
  dei BMC trovati.
- [smb-audit](smb-audit.md), [finding-correlate](finding-correlate.md): per
  il rischio di relay NTLM (LLMNR/NBT-NS più firma SMB non obbligatoria).
- [port-scan](port-scan.md), [remote-access-audit](remote-access-audit.md):
  sugli `hosts` trovati, con [split](split.md).
- [cve-lookup](cve-lookup.md), [kev-check](kev-check.md): sulle `services`.
- [snmp-check](snmp-check.md): l'altro protocollo con cui i dispositivi di
  rete si descrivono.
- [risk-score](risk-score.md), [remediation-advisor](remediation-advisor.md),
  [compliance-map](compliance-map.md): per ordinare, correggere e mappare i
  finding.
