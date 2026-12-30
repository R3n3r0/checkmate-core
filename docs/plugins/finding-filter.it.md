# finding-filter

Categoria `transform`, binario `finding-filter` (`plugins/findingfilter`),
runtime subprocess. Non fa connessioni di rete. Basta un rootfs base.

## Cosa fa

Applica ai finding arrivati dai nodi a monte regole di **soppressione** e di
**rischio accettato**, e passa la lista filtrata ai nodi a valle (`notify`,
`risk-score`, `remediation-advisor`...):

| Azione | Effetto sul finding |
|---|---|
| `suppress` | Tolto dalla lista, riportato in `suppressed` con motivo, owner e scadenza |
| `set_severity` | Gravità cambiata; quella originale in `evidence.original_severity` |
| `tag` | Etichette aggiunte in `evidence.tags` |

Le regole si applicano in ordine. Per ogni finding la prima `suppress` valida
che corrisponde lo toglie; altrimenti la prima `set_severity` valida ne cambia
la gravità, e tutte le `tag` valide aggiungono le loro etichette. Le regole
applicate a un finding tenuto sono in `evidence.filter_rules` (indice,
azione, motivo, owner, scadenza). I finding in ingresso non vengono
modificati: si lavora su copie.

**Scadenza.** `expires` (`AAAA-MM-GG`, UTC) è obbligatoria per `suppress`
(un rischio accettato va rivisto) e facoltativa per le altre azioni. Una
regola vale fino al giorno di scadenza compreso. Dal giorno dopo **non si
applica più** e finisce in `expired_rules`, con quanti finding avrebbe
toccato in questo run: il finding torna nella lista e un nodo collegato a
`expired_rules` (un `notify`) avvisa chi deve rinnovare o chiudere
l'eccezione.

**Regola o triage.** Il filtro è una regola del workflow, scritta prima di
vedere i finding, che cambia la lista per i nodi a valle (notifiche,
ticket). Per decidere su un finding preciso, dopo averlo guardato, c'è il
triage della console (rischio accettato con scadenza, falso positivo), che
cambia dashboard, scadenze SLA e `sla-breaches` ma non la lista del run:
vedi «Il triage» in [03-findings.md](../plugin-dev/03-findings.md#il-triage).

## Perché la lista esce su `kept` e non su `findings`

L'host legge i finding solo dalla porta che si chiama `findings`, e chi la
emette diventa proprietario delle impronte che contiene (vedi
[03-findings.md](../plugin-dev/03-findings.md#plugin-che-arricchiscono-o-analizzano-i-finding)).
Se il filtro emettesse lì la lista filtrata:

- **soppressione**: i finding soppressi risulterebbero "non visti" dal
  filtro; quelli di cui il filtro fosse proprietario verrebbero **risolti
  come se fossero corretti**;
- **gravità alzata**: il finding passerebbe al filtro (a parità di impronta
  vince la gravità più alta), che da quel momento ne deciderebbe la
  risoluzione. In un run in cui lo scanner non guarda (host giù) ma il filtro
  emette `findings`, il finding si risolverebbe;
- **gravità abbassata**: non arriverebbe mai allo storico, perché vince la
  gravità più alta, quella dello scanner.

Con `kept` lo storico resta quello degli scanner: la soppressione è una vista
per i nodi a valle, non una modifica dello storico. Un finding soppresso resta
aperto (e visibile) nella pagina dei finding, con la gravità dello scanner; è
il ramo a valle del filtro (notifiche, punteggi, piani) a non vederlo. Il
test `TestSemanticaHost` lo verifica con lo store vero dell'host, insieme
alla controprova: un filtro che emettesse `findings` prenderebbe la CVE e la
risolverebbe al primo run in cui lo scanner non guarda.

La porta `kept` è di tipo `findings`, quindi si collega agli ingressi dei
plugin di analisi. Un nodo a valle che riemettesse quei finding sulla propria
uscita `findings` ne diventerebbe proprietario, con le conseguenze sopra:
`risk-score`, `finding-correlate` e `compliance-map` emettono solo kind
propri, `remediation-advisor` e `llm-triage` nessun finding.

## Configurazione

| Campo | Tipo | Descrizione |
|---|---|---|
| `rules` | lista JSON (o testo che la contiene) | Le regole, al massimo 500 (insieme a quelle della porta `rules`). Obbligatorio se la porta `rules` non è collegata |

Una regola:

```json
{
  "match": {"asset": "*.lab.example.com", "kind": "http-header", "min_severity": "low"},
  "action": "suppress",
  "reason": "ambiente di laboratorio, non raggiungibile da Internet",
  "expires": "2026-12-31",
  "owner": "team-web"
}
```

| Campo | Significato |
|---|---|
| `match.kind`, `match.key`, `match.asset` | Un glob o una lista di glob (`*`, `?`), senza distinzione di maiuscole. `asset` si confronta anche con l'host della URL |
| `match.severity` | Una gravità o una lista |
| `match.min_severity`, `match.max_severity` | Intervallo di gravità |
| `action` | `suppress`, `set_severity`, `tag` |
| `severity` | Per `set_severity`: la nuova gravità |
| `tags` | Per `tag`: da 1 a 10 etichette |
| `reason` | Obbligatorio, al massimo 500 caratteri |
| `expires` | `AAAA-MM-GG`; obbligatorio per `suppress` |
| `owner` | Chi ha deciso l'eccezione, al massimo 200 caratteri |

`match` deve avere almeno un criterio: una regola senza criteri varrebbe per
ogni finding. Campi sconosciuti, azioni ignote, date in un altro formato e
`suppress` senza scadenza o senza motivo vengono rifiutati con un errore che
indica la regola.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `findings` | `findings` | Finding da filtrare (obbligatorio) |
| ingresso `findings_b`, `findings_c` | `findings` | Altri rami |
| ingresso `rules` | `rules` | Regole prodotte da un altro nodo, per esempio `vex_rules` di [csaf-advisory](csaf-advisory.md) (le dichiarazioni VEX del vendor). Stessa forma e stessa validazione di quelle della config (motivo obbligatorio, scadenza per `suppress`); si applicano dopo di esse |
| uscita `kept` | `findings` | La lista filtrata |
| uscita `suppressed` | `suppressed` | I finding soppressi (con `fingerprint`) e `suppressed_rule`, `suppressed_reason`, `suppressed_owner`, `suppressed_expires` |
| uscita `expired_rules` | `rules` | Le regole scadute: `rule` (indice), `action`, `reason`, `owner`, `expires`, `match`, `would_match`. **Assente** se nessuna regola è scaduta |
| `summary` | — | `in`, `kept`, `suppressed`, `expired_rules`, `discarded` |

La UI è una tabella dei finding soppressi e delle regole scadute.

## Finding

Nessuno sulla porta `findings`, per le ragioni sopra.

## Esempi di workflow

Notifiche solo per ciò che non è un rischio accettato, e avviso sulle
eccezioni scadute:

```
nmap-scan ──findings──▶ finding-filter ──kept──▶ risk-score ──assets──▶ template ──▶ notify
                             └──expired_rules──▶ notify (canale del team sicurezza)
```

Rischio accettato con gravità ridotta per il piano di rimedio:

```json
{"rules": [{"match": {"kind": "tls-protocol", "key": "tls1.1", "asset": "legacy-pos.example.com"},
            "action": "set_severity", "severity": "low",
            "reason": "terminale POS non aggiornabile, sostituzione a marzo", "expires": "2027-03-31", "owner": "it-negozi"}]}
```

Rischio accettato: nessun ticket per il TLS vecchio di un server in
dismissione, fino alla scadenza.

```
tls-check ──findings──▶ finding-filter ──kept──▶ jira-ticket
```

```json
{"rules": [{"match": {"kind": "tls-protocol", "asset": "legacy.example.com"}, "action": "suppress",
            "reason": "Server in dismissione, sostituito entro giugno 2027 (change CHG-1234)",
            "expires": "2027-06-30", "owner": "team-infra"}]}
```

Etichette sulle CVE gravi di produzione, prima degli issue GitHub:
`{"match": {"kind": "cve", "asset": "*.prod.example.com", "min_severity": "high"}, "action": "tag", "tags": ["prod", "priorita-alta"], "reason": "Asset di produzione esposti ai clienti"}`.

Nel form `rules` è un campo di testo: la lista si scrive come JSON. Gli
esempi nel dettaglio del plugin la contengono già in questa forma.

## Limiti

- La soppressione non tocca lo storico dei finding dell'host: la pagina dei
  finding continua a mostrarli. Per uno storico "silenziato" servirebbe una
  funzione dell'host.
- La data di oggi è quella dell'host in UTC.

## Vedi anche

[risk-score](risk-score.md), [markdown-report](markdown-report.md),
[jira-ticket](jira-ticket.md), [github-issue](github-issue.md) e
[siem-forward](siem-forward.md), i nodi da mettere dopo `kept`;
[filter](filter.md) e [list-ops](list-ops.md) per dati che non sono finding.
