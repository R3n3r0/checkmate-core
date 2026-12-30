# endpoint-coverage

Categoria `diff`, binario `endpoint-coverage` (`plugins/endpointcoverage`),
runtime subprocess. Non richiede comandi di sistema: basta un rootfs base.

## Cosa fa

Confronta i dispositivi che l'EDR e l'MDM conoscono con gli host che gli
scanner hanno visto in rete ([smb-audit](smb-audit.md),
[port-scan](port-scan.md), un [csv](csv.md)) e con i computer di Active
Directory ([ad-ldap-audit](ad-ldap-audit.md)). Dice quali host non hanno un
agente, quali l'hanno fermo o compromesso, dove l'antivirus è disattivato e
quali dispositivi non sono conformi.

Fonti di questa prima fase, con **una sola app Entra ID** e permessi
applicativi di **sola lettura**:

| Fonte (`providers`) | API | Permesso | Cosa legge |
|---|---|---|---|
| `defender` | Defender for Endpoint, `GET /api/machines` | `Machine.Read.All` (WindowsDefenderATP) | `computerDnsName`, `lastSeen`, `healthStatus`, `onboardingStatus`, `defenderAvStatus`, `lastIpAddress`, `agentVersion` |
| `intune` | Microsoft Graph, `GET /v1.0/deviceManagement/managedDevices` | `DeviceManagementManagedDevices.Read.All` | `deviceName`, `complianceState`, `lastSyncDateTime`, `operatingSystem` |

Il token arriva da Entra ID con il flusso client credentials. Le pagine si
seguono con `@odata.nextLink`, che deve restare sullo stesso host della
prima richiesta. Defender ammette circa 100 chiamate al minuto per tenant: il
plugin ne fa al massimo 90 e rispetta `429` e `Retry-After`. Licenze, app e
consenso dell'amministratore sono del cliente. CrowdStrike, SentinelOne e
Jamf sono previsti nelle fasi successive.

### Come si associa un host a un dispositivo

Ogni host in ingresso porta tutti i nomi e gli IP noti (dalle righe di
smb-audit `host`, `hostname`, `netbios_name`; dai computer di AD `host`,
`dns_hostname`, `name`). Gli host con un FQDN o un IP in comune, per esempio
la stessa macchina vista da smb-audit e da AD, diventano uno solo. Poi, per
ogni fonte:

1. **FQDN esatto** (minuscolo, senza punto finale).
2. **Nome breve**, solo se uno dei due lati non ha il dominio: `web.dmz` e
   `web.lab` restano macchine diverse.
3. **IP**, l'ultimo che il dispositivo ha riportato.

Più dispositivi con lo stesso nome sono la stessa macchina reinstallata: vale
il più recente. Un **match ambiguo** (nomi brevi uguali con nomi diversi, lo
stesso nome breve in un altro dominio, un IP riportato da dispositivi
diversi, un host noto solo per IP che nessun dispositivo riporta) va
nell'uscita `uncertain`, **mai** fra i non protetti.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `providers` | lista | — | **Obbligatorio.** `defender`, `intune` |
| `tenant_id` | stringa | — | **Obbligatorio.** GUID o dominio del tenant |
| `client_id` | stringa | — | **Obbligatorio.** GUID dell'app |
| `client_secret_env` | stringa | — | **Obbligatorio.** Nome della variabile d'ambiente con il segreto dell'app, da elencare in `PLUGIN_ENV_ALLOW` |
| `defender_region` | stringa | `global` | Endpoint della API di Defender: `global`, `eu`, `us`, `uk` |
| `host_path` | stringa | — | Campo dell'host negli oggetti di `discovered`, se non è `host` |
| `exclude` | lista | — | Glob di host, nomi o IP da non valutare (`printer-*`, `10.0.9.*`), al massimo 200 |
| `edr_stale_days` | intero | 7 | Agente stantio dopo questi giorni senza contatto, 1–365 |
| `mdm_stale_days` | intero | 30 | Dispositivo MDM stantio dopo questi giorni senza sincronizzazione, 1–365 |
| `require_mdm` | booleano | false | Emette `mdm/missing` per gli host che Intune non conosce; richiede `intune` |
| `ip_only_uncovered` | booleano | false | Un host noto solo per IP e senza dispositivo con quell'indirizzo è scoperto invece che incerto |
| `include_stale_computers` | booleano | false | Valuta anche i computer di AD stantii o disabilitati |
| `expected_inputs` | intero | 0 | Sotto questo numero di ingressi arrivati (0–2) il nodo non emette findings |
| `max_discovered` | intero | 50000 | Host al massimo, fino a 200000 |
| `max_devices` | intero | 200000 | Dispositivi al massimo per fonte, fino a 1000000 |
| `timeout_ms` | intero | 60000 | Per richiesta, massimo 300000 |

Le URL delle API non sono configurabili dal workflow: chi lo modifica
potrebbe dirottare il token verso un proprio server. Valori fuori scala e
campi sconosciuti vengono rifiutati.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `discovered` | `any` | **Obbligatorio.** Host scoperti: stringhe, oggetti (`hosts` di smb-audit, `result` di port-scan, righe di csv), liste di liste da [collect](collect.md) |
| ingresso `computers` | `any` | Facoltativo: i `computers` di ad-ldap-audit. Quelli stantii o disabilitati non si valutano |
| uscita `result` | `any` | `hosts`, `uncovered`, `covered`, `uncertain`, `counts` (per stato e fonte), `providers` (dispositivi, pagine, dispositivi non associati ad alcun host, errore), `complete`, `warnings` |
| uscita `uncovered` | `any` | Host senza protezione efficace: `host`, `names`, `ips`, `sources`, `edr_status` (`missing`, `stale`, `impaired`), `mdm_status`, il dispositivo associato in `edr`/`mdm`. È la lista da mandare a [split](split.md) e a uno scanner |
| uscita `covered` | `any` | Host con l'agente attivo, con il dispositivo associato e la base del match (`fqdn`, `name`, `ip`) |
| uscita `uncertain` | `any` | Host con un match ambiguo e il motivo in `reason` |
| uscita `findings` | `findings` | Finding `endpoint-coverage` |

## Finding

Asset: l'host come arriva in ingresso (l'IP per le righe di smb-audit, il
nome DNS per i computer di AD), così i finding si ritrovano sotto lo stesso
asset degli scanner.

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `endpoint-coverage` | `edr/missing` | `medium` | Nessun dispositivo Defender per l'host, o solo uno visto dalla device discovery e non onboarded |
| `endpoint-coverage` | `edr/stale` | `medium` | Il dispositivo associato non riferisce da oltre `edr_stale_days`, o Defender lo segna `Inactive` |
| `endpoint-coverage` | `edr/impaired` | `medium` | `healthStatus` `NoSensorData` o `ImpairedCommunication` |
| `endpoint-coverage` | `edr/av-disabled` | `high` | `defenderAvStatus` `Disabled` |
| `endpoint-coverage` | `edr/outdated` | `low` | `defenderAvStatus` `NotUpdated` |
| `endpoint-coverage` | `mdm/noncompliant` | `medium` | `complianceState` `noncompliant`, `conflict` o `error` |
| `endpoint-coverage` | `mdm/stale` | `low` | Nessuna sincronizzazione con Intune da oltre `mdm_stale_days` |
| `endpoint-coverage` | `mdm/missing` | `low` | Solo con `require_mdm`: nessun dispositivo Intune per l'host |

Date, ID dei dispositivi e base del match stanno in evidence. Gli host
incerti non producono finding.

L'uscita `findings`, e con lei `uncovered`, `covered` e `uncertain`,
**non** viene emessa se una fonte non è stata letta per intero (token
rifiutato, permesso mancante, pagina in errore, `@odata.nextLink` verso un
altro host, dispositivi oltre `max_devices`), se gli host superano
`max_discovered` o se gli ingressi arrivati sono meno di `expected_inputs`.
Un elenco a metà farebbe sembrare scoperti gli host delle pagine mancanti.
Il motivo è in `result.warnings`.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Host SMB e computer di AD senza Defender

```json
{"providers": ["defender"], "tenant_id": "contoso.onmicrosoft.com",
 "client_id": "00000000-0000-0000-0000-000000000000", "client_secret_env": "ENTRA_COVERAGE_SECRET",
 "defender_region": "eu", "expected_inputs": 2}
```

`hosts` di smb-audit va in `discovered`, `computers` di ad-ldap-audit in
`computers`. Con `expected_inputs: 2` i finding non si risolvono se uno dei
due rami non arriva. [servicenow-ticket](servicenow-ticket.md) apre un ticket
per ogni host senza agente.

```
smb-audit ──hosts──────▶ endpoint-coverage ──findings──▶ servicenow-ticket
ad-ldap-audit ──computers──┘
```

### Host non protetti sotto scansione approfondita

```json
{"providers": ["defender"], "tenant_id": "11111111-2222-3333-4444-555555555555",
 "client_id": "00000000-0000-0000-0000-000000000000", "client_secret_env": "ENTRA_COVERAGE_SECRET",
 "host_path": "host", "ip_only_uncovered": true, "exclude": ["10.0.9.*"]}
```

Gli host di [port-scan](port-scan.md) sono noti solo per IP: con
`ip_only_uncovered` quelli che nessun dispositivo riporta contano come
scoperti. L'uscita `uncovered` passa da [split](split.md) a
[nmap-scan](nmap-scan.md), poi a [cve-lookup](cve-lookup.md) e
[kev-check](kev-check.md): le macchine che nessuno sorveglia sono le prime da
guardare.

```
port-scan ──result──▶ endpoint-coverage ──uncovered──▶ split ──▶ nmap-scan ──▶ cve-lookup ──▶ kev-check
```

### Conformità Intune dei portatili

```json
{"providers": ["defender", "intune"], "tenant_id": "contoso.onmicrosoft.com",
 "client_id": "00000000-0000-0000-0000-000000000000", "client_secret_env": "ENTRA_COVERAGE_SECRET",
 "require_mdm": true, "mdm_stale_days": 30}
```

Defender e Intune insieme sui computer di AD: oltre agli agenti, i
dispositivi non conformi o che non si sincronizzano da 30 giorni e, con
`require_mdm`, quelli che Intune non conosce. [notify](notify.md) manda il
riepilogo.

```
ad-ldap-audit ──computers──▶ endpoint-coverage ──findings──▶ notify
```

## Limiti

- Solo Defender for Endpoint e Intune. CrowdStrike, SentinelOne e Jamf
  arriveranno nelle fasi successive.
- Il match è per nome e IP: due macchine con lo stesso nome nello stesso
  dominio (un clone) sembrano una sola, e un dispositivo che ha cambiato IP
  da poco non si associa a un host noto solo per l'indirizzo vecchio.
- `defenderAvStatus` non è riportato da tutti i tenant: senza, `edr/av-disabled`
  e `edr/outdated` non si emettono.
- I dispositivi dell'EDR che nessuno scanner ha visto sono contati
  (`unmatched_devices`) ma non producono finding: possono essere portatili
  fuori sede.
- Un tenant con più di `max_devices` dispositivi per fonte non produce
  finding: alzare il tetto.

## Sicurezza

- **Sola lettura**: solo GET. Nessuna azione sui dispositivi (isolamento,
  scansione antivirus, offboarding, cancellazione), e i permessi richiesti
  sono quelli di sola lettura.
- Il segreto dell'app arriva dalla variabile il cui nome è in
  `client_secret_env`; segreto e token non compaiono mai in risultati,
  finding, log o errori. Gli errori di Entra ID riportano solo il codice
  AADSTS.
- Le URL delle API sono fisse nel binario (con le sole varianti regionali di
  Defender); `@odata.nextLink` verso un altro host viene rifiutato, così il
  token non lascia mai i domini Microsoft.
- Le risposte sono trattate come ostili: tetti di 64 MiB per pagina, campi
  troncati, caratteri di controllo tolti.
- Ogni richiesta passa dal client netguard, che rifiuta i redirect verso un
  altro host: metadata cloud e link-local sono sempre bloccati.

## Plugin collegati

- [ad-ldap-audit](ad-ldap-audit.md): i computer del dominio per l'ingresso
  `computers`.
- [smb-audit](smb-audit.md), [port-scan](port-scan.md): gli host visti in
  rete per l'ingresso `discovered`.
- [split](split.md), [nmap-scan](nmap-scan.md): approfondire gli host
  scoperti.
- [finding-correlate](finding-correlate.md),
  [servicenow-ticket](servicenow-ticket.md): unire un host senza EDR a
  SMBv1 o a una CVE sullo stesso host, e aprire il ticket.
- [compliance-map](compliance-map.md),
  [remediation-advisor](remediation-advisor.md): controlli dei framework e
  passi di correzione per `endpoint-coverage`.
