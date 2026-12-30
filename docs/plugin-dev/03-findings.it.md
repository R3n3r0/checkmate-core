# 3. I finding

Riferimento: `plugincontract/finding.go`.

Un finding è un'osservazione su un asset che vale la pena ricordare fra una
scansione e l'altra: una porta aperta, un certificato in scadenza, una CVE,
un header di sicurezza mancante. Il plugin li mette nell'uscita `findings`;
a fine run l'host li confronta con quelli del run precedente dello stesso
workflow e registra cosa è comparso, cosa è sparito e cosa è cambiato.

Non tutti i plugin ne producono: i nodi di trasformazione no.

Il formato è in `plugincontract/finding.go`; il salvataggio, il confronto
con il run precedente, il triage e gli eventi sono in `services/findings` e
nel nodo `finding-events@builtin`. Le regole di questa pagina sono quelle
che l'host applica.

## La porta

```go
Outputs: []plugincontract.Port{
	{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding del controllo"},
},
```

`FindingsPort` vale `findings`, `TypeFindings` vale `findings`. L'host cerca
i finding solo in quella chiave di `Output.Data`, come lista.

```go
fs := []plugincontract.Finding{ /* ... */ }
data[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
```

`FindingsData` converte in `[]any` di `map[string]any`: è la forma che i nodi
a valle ricevono comunque nel runtime subprocess, e che il plugin deve usare
anche nel runtime `.so` perché un `[]Finding` arriverebbe tale e quale a un
plugin che si aspetta `[]any`.

## Il formato

| Campo | JSON | Obbligatorio | Significato |
|---|---|---|---|
| `Asset` | `asset` | sì | L'oggetto osservato: IP, hostname o URL |
| `Kind` | `kind` | sì | La famiglia del finding, in kebab-case: `open-port`, `cve`, ... |
| `Key` | `key` | sì | Distingue i finding dello stesso `Kind` sullo stesso `Asset` |
| `Severity` | `severity` | no | `info`, `low`, `medium`, `high`, `critical`. Vuota vale `info` |
| `Title` | `title` | sì | Una riga leggibile: "OpenSSH 8.2 vulnerabile a CVE-2024-6387" |
| `Detail` | `detail` | no | Il problema e, se c'è, come correggerlo |
| `Port`, `Protocol` | `port`, `protocol` | no | Se il finding riguarda un servizio |
| `Evidence` | `evidence` | no | Dati grezzi a supporto: banner, header, record DNS |
| `References` | `references` | no | URL di approfondimento: advisory, NVD, documentazione |

`Normalize()` toglie gli spazi attorno ad `Asset`, mette `info` se la gravità
manca, e ritorna `false` se manca uno fra `Asset`, `Kind`, `Key`, `Title` o
se la gravità non è una delle cinque. Un finding che non supera `Normalize`
non è un finding: chiamarla prima di emetterlo.

```go
f := plugincontract.Finding{
	Asset: "10.0.0.5", Kind: "open-port", Key: "tcp/23",
	Severity: plugincontract.SeverityHigh,
	Title:    "Telnet esposto su 23/tcp",
	Detail:   "Telnet trasmette credenziali in chiaro: disattivalo e usa SSH.",
	Port:     23, Protocol: "tcp",
	Evidence: map[string]any{"banner": banner},
}
if f.Normalize() {
	fs = append(fs, f)
}
```

## L'identità

L'identità di un finding è la terna `(Asset, Kind, Key)`. Due run che
riportano la stessa terna parlano della stessa cosa. `Fingerprint()` la
riduce a un'impronta:

```go
sha256(strings.ToLower(Asset) + "\x00" + Kind + "\x00" + Key)  // primi 16 byte, in esadecimale
```

Solo `Asset` è confrontato senza distinzione di maiuscole. `Kind` e `Key` no:
`tcp/22` e `TCP/22` sono due finding diversi.

### Scegliere una Key stabile

La regola: **la Key cambia solo quando cambia la cosa di cui si parla**. Ciò
che varia da un run all'altro va in `Title`, `Detail` o `Evidence`.

| Bene | Male | Perché |
|---|---|---|
| `tcp/22` | `tcp/22 OpenSSH 8.2` | Un aggiornamento di versione farebbe sparire e ricomparire la porta |
| `CVE-2024-6387` | `CVE-2024-6387 (CVSS 8.1)` | Il punteggio può essere rivisto |
| `strict-transport-security` | `hsts mancante da 3 giorni` | Il conteggio cambia a ogni run |
| `expiry` | `scade il 2027-01-10` | Al rinnovo il finding sarebbe "nuovo" invece che "cambiato" |

Altre regole:

- Minuscole quando il dominio lo permette (nomi di header, algoritmi,
  protocolli). Gli identificativi con una forma canonica la mantengono
  (`CVE-2024-6387`).
- Nessun separatore ambiguo: `/` fra le parti (`kex/diffie-hellman-group1-sha1`).
- Nessun dato sensibile: la Key finisce nell'impronta, nei log e nelle
  notifiche.
- Un finding per problema, non uno per run: tre header mancanti sono tre
  finding con tre Key, non uno con l'elenco nel titolo.

### Scegliere l'Asset

- Lo stesso valore che l'utente ha indicato come bersaglio (l'host del nodo,
  la riga del CSV), così che i finding di plugin diversi sullo stesso
  bersaglio si ritrovino sotto lo stesso asset.
- Per i plugin HTTP, l'origine `schema://host[:porta]`, senza path, query o
  credenziali (che possono contenere token).
- Per i plugin DNS, il dominio interrogato.
- La porta va in `Port`/`Protocol` e, se distingue il finding, nella Key; non
  nell'Asset.

### L'host, derivato dall'asset

All'ingest l'host calcola da `Asset` anche un **host**, la macchina a cui
l'asset appartiene (`findings.HostOf`): `127.0.0.1`, `http://127.0.0.1:18765`
e `http://127.0.0.1:18765/` hanno tre asset diversi ma lo stesso host
`127.0.0.1`. Da una URL si prende l'hostname (minuscolo, senza porta,
credenziali né parentesi IPv6), da `host:porta` l'host, da un IP la forma
canonica, da un nome il nome in minuscolo senza punto finale. Un asset che
non è un host (`workflow` di `compliance-map`, una `CVE-…` di
`finding-correlate`) ha host vuoto e nella console compare sotto «—».

L'host serve solo a raggruppare (console, dashboard, report, filtro
`host=`): **non fa parte dell'identità**, che resta `(Asset, Kind, Key)`. Il
plugin non lo imposta e non deve cambiare il proprio Asset per ottenerne uno
diverso: cambiare l'Asset cambia il fingerprint, e tutta la storia del
finding ricomincerebbe da capo (il vecchio risolto, il nuovo comparso).

Agli host l'utente può dare proprietario, tag e criticità (pagina «Asset»
della console, `/api/assets`). Sono dati della console, uniti ai finding
quando si leggono dal database. I finding che uno scanner emette e che
arrivano su una porta `findings` sono quelli prodotti nel run, **senza**
`owner`, `tags` né `criticality`: risk-score, per esempio, non tiene conto
della criticità dell'host. Li hanno invece i finding emessi dai nodi
integrati che leggono lo storico: [finding-events](../plugins/finding-events.md)
(su `new`, `resolved`, `reopened`, `changed`, `events`) e
[sla-breaches](../plugins/sla-breaches.md). Sono campi in più accanto a
quelli del formato, vuoti ma presenti se l'host non ne ha: un nodo a valle
può instradare per proprietario (list-ops con `where owner equals
team-web`), e l'ingest li ignora, non fanno parte del finding né
dell'impronta. Il plugin non deve inventare questi campi nell'evidence per
simularli.

## Gravità

| Gravità | Rank | Uso |
|---|---|---|
| `info` | 0 | Osservazione senza rischio di per sé: una porta aperta attesa, un sottodominio |
| `low` | 1 | Configurazione migliorabile, sfruttabile solo in condizioni particolari |
| `medium` | 2 | Debolezza concreta: protocollo deprecato, header di sicurezza mancante su un sito con login |
| `high` | 3 | Esposizione seria: servizio in chiaro con credenziali, CVE sfruttabile da remoto |
| `critical` | 4 | Compromissione probabile o in corso: RCE senza autenticazione, credenziali di default |

`Severity.Rank()` dà la posizione (-1 se non valida), `Severity.Valid()` dice
se è una delle cinque. La gravità fa parte del contenuto, non dell'identità:
cambiarla rende il finding "cambiato".

## Il ciclo di vita

L'host confronta i finding di un run con quelli dell'ultimo run dello stesso
workflow. Il confronto è per workflow: lo stesso asset in due workflow
diversi ha due storie separate.

```mermaid
stateDiagram-v2
    [*] --> nuovo: impronta mai vista
    nuovo --> aperto: presente al run dopo
    aperto --> aperto: presente, stesso contenuto
    aperto --> cambiato: presente, contenuto diverso
    cambiato --> aperto: presente, stesso contenuto
    aperto --> risolto: assente in un run riuscito
    cambiato --> risolto: assente in un run riuscito
    nuovo --> risolto: assente in un run riuscito
    risolto --> riaperto: di nuovo presente
    riaperto --> aperto: presente al run dopo
```

- **nuovo**: l'impronta non è mai comparsa in quel workflow.
- **cambiato**: l'impronta c'era, ma gravità o titolo sono diversi. Dettaglio
  ed evidenze si aggiornano senza un evento nella storia; il nodo
  finding-events riporta anche il cambio delle sole evidenze (`changes:
  ["evidence"]`), a meno di `ignore_evidence`.
- **risolto**: l'impronta c'era e in questo run non c'è.
- **riaperto**: un finding risolto ricompare.

**Un finding si risolve solo quando l'host è sicuro che il controllo sia
stato fatto.** Le regole, in `services/findings/ingest.go`:

- il run deve essere `SUCCESS`: se è `FAILED` (un nodo in errore, un timeout)
  non si risolve nulla;
- si risolvono solo i finding prodotti l'ultima volta da un nodo che in
  questo run è stato **eseguito con successo e ha emesso l'uscita
  `findings`**, anche vuota. Un nodo di un ramo saltato (filtro, router) non
  risolve nulla;
- con un nodo che itera (a valle di `split`, `csv`, `subdomain-enum`), basta
  un giro senza uscita `findings` perché nessun finding di quel nodo venga
  risolto in questo run;
- in una ripresa (`POST /api/runs/:runId/resume`) un nodo **riusato** non è
  stato eseguito: i finding della sua uscita contano come visti (restano
  aperti, o vengono salvati se il run ripreso era stato interrotto prima di
  farlo) ma non ne risolve nessuno, nemmeno se la ripresa riesce;
- un run che supera 10000 finding distinti non risolve nulla.

Ne segue la regola più importante per chi scrive il plugin:

> Una lista `findings` **vuota** vuol dire "ho controllato e non c'è nulla",
> e chiude i finding aperti di quel nodo. Se il controllo **non** è stato
> fatto (host giù, handshake fallito, DNS in errore), il plugin **non emette**
> l'uscita `findings`, oppure ritorna un errore se senza quel controllo il
> risultato non ha senso. I plugin inclusi seguono la prima strada: il nodo
> riesce, gli altri dati arrivano a valle, e i finding restano aperti.

## Il triage

Lo stato `open`/`resolved` lo decidono i run. Il **triage** è la decisione
di una persona sullo stesso finding, salvata accanto e indipendente
(`services/findings/triage.go`, `PATCH /api/findings/{id}/triage`, la
console nella pagina «Finding»):

| Stato | Console | Richiede | Vale per |
|---|---|---|---|
| `none` | da valutare | — | tutti |
| `acknowledged` | presa in carico | — | solo aperti |
| `accepted_risk` | rischio accettato | motivo e scadenza, al massimo fra un anno | tutti |
| `false_positive` | falso positivo | motivo | tutti |
| `fixed_pending_verification` | corretto, da verificare | — | solo aperti |

Accanto allo stato ci sono un **assegnatario** (testo libero; la console
propone l'utente SSO), i **commenti** (autore, ora, al massimo 4000
caratteri, non modificabili) e la **storia** (`GET
/api/findings/{id}/history`): ogni cambio di stato o di assegnatario, con
chi l'ha fatto, il motivo e la scadenza dati allora. I cambi automatici
hanno autore `sistema` e una causa (`expired`, `resolved`, `seen_again`,
`escalated`). Scrivere è di operator e admin, come ogni altra modifica, e
finisce nell'audit log.

Il triage **non tocca l'identità né la storia dei run**: un plugin non lo
vede, non lo riceve in ingresso e non può impostarlo. Le regole con cui si
incrocia con il ciclo di vita:

- **Un finding risolto che ricompare tiene `false_positive` e
  `accepted_risk`** (fino alla scadenza). Sono decisioni sulla cosa, non sul
  run: se lo scanner smette di vederlo per una settimana e poi lo ritrova, il
  falso positivo resta tale.
- **Presa in carico e correzione finiscono con la risoluzione.** Quando un run
  risolve un finding `acknowledged` o `fixed_pending_verification`, il triage
  torna a `none` (causa `resolved`); l'assegnatario resta, così se il finding
  ricompare si sa chi se ne era occupato.
- **Una correzione smentita torna presa in carico.** Un finding
  `fixed_pending_verification` che un run vede ancora torna `acknowledged`
  (causa `seen_again`): la correzione non ha funzionato, o non è ancora in
  produzione.
- **Un rischio accettato la cui gravità sale va rivalutato.** Se un run (o un
  arricchitore come `kev-check`) alza la gravità di un finding
  `accepted_risk`, il triage torna a `none` (causa `escalated`): il rischio
  accettato era un altro. Un falso positivo resta tale.
- **Un rischio accettato scaduto torna a `none`.** Le letture lo trattano
  così dal momento della scadenza (filtri, conteggi, `due_at`/`overdue`,
  report); un controllo periodico dell'host (ogni ora, e all'avvio) riscrive
  la riga con la sua voce nella storia (causa `expired`). Una scadenza data
  come giorno (`2027-01-10`) vale fino alla fine di quel giorno (UTC),
  come le regole di `finding-filter`.

Rischi accettati (non scaduti) e falsi positivi sono **soppressi**:

- non sono mai in ritardo (`overdue` è falso, il filtro `overdue=true` non li
  trova), anche se conservano `due_at`;
- non arrivano a `sla-breaches@builtin`, che quindi non li riemette come
  `sla-breach`;
- non contano negli aperti della dashboard (`open_total`, `open_by_severity`,
  gli host più a rischio) né nella metrica `checkmate_findings_open`: la
  dashboard li conta a parte (`accepted_total`, `false_positive_total`, e
  `accepted_expiring_30d` per i rischi che scadono nei prossimi 30 giorni).

La lista dei finding (`GET /api/findings`, l'export, i report) li mostra
tutti finché non si filtra: `triage=active` toglie i soppressi (è la vista
«Attivi», predefinita nella console), `triage=suppressed` tiene solo quelli,
`triage=<stato>` uno stato, `assignee=` un assegnatario (`-` nessuno),
`expires_within=N` i rischi accettati che scadono entro N giorni. L'export CSV
ha le colonne del triage in fondo (`triage_state`, `triage_reason`,
`triage_expires_at`, `assignee`, `triage_updated_by`, `triage_updated_at`), e
i report una riga «Triage» per ogni finding che ne ha uno.

### Triage o `finding-filter`?

Sopprimono entrambi, ma in punti diversi:

- **Il triage** è una decisione su un finding preciso, presa da una persona
  dopo averlo guardato, con motivo, scadenza e storia. Cambia la console, la
  dashboard, le scadenze SLA e `sla-breaches`; **non** cambia cosa vedono i
  nodi a valle nel run (notifiche, ticket, correlazioni ricevono anche i
  falsi positivi). Fa eccezione `finding-events@builtin`, che per default
  non emette nuovi, riaperti e cambiati dei finding soppressi
  (`include_suppressed` per averli); i risolti li emette sempre.
- **`finding-filter`** è una regola nel workflow, scritta prima di vedere i
  finding (per kind, asset, chiave, gravità): toglie i finding dalla lista che
  arriva ai nodi a valle, e quindi dalle notifiche e dai ticket, ma non dallo
  storico, che resta quello dello scanner.

Un falso positivo isolato si segna con il triage. Una classe di finding che
non deve mai far partire una notifica o un ticket (gli `info` di un certo
kind, un asset di test) si toglie con `finding-filter` prima del nodo che
notifica. I due si combinano: `finding-filter` per il rumore noto, il triage
per le decisioni caso per caso.

### Quando si registra, e il nodo finding-events

I finding si registrano **a fine run**, quando tutti i nodi hanno finito.
Un nodo che deve sapere cosa il run ha cambiato nello storico,
`finding-events@builtin`, è per l'engine una **barriera**: parte per
ultimo, quando nient'altro del run è in corso o pronto a partire, e subito
prima l'host registra i finding raccolti fin lì (`RecordRunPartial`) e gli
passa le transizioni che ha scritto. Le regole sopra valgono anche qui, con
due strette in più:

- si risolve solo se gli esiti fin lì sono tutti riusciti (un errore dentro
  un giro di ciclo basta a non risolvere nulla);
- si risolvono solo i finding di un nodo che ha guardato: i finding senza
  nodo o orfani, per cui vale la regola per workflow, si risolvono solo a
  fine run, perché un nodo venuto dopo potrebbe ancora riportarli.

A fine run la registrazione completa riceve tutte le uscite: i finding già
registrati si ritrovano identici e non producono eventi doppi. Le porte di
finding-events (`new`, `resolved`, ...) non si chiamano `findings`: non
vengono ingerite, e il nodo non diventa proprietario di nulla. Vedi la
[scheda](../plugins/finding-events.md).

## Plugin che arricchiscono o analizzano i finding

Alcuni plugin non scansionano nulla: ricevono i finding prodotti a monte e
li arricchiscono (KEV, EPSS), li correlano, li mappano su un framework, li
filtrano o li riassumono. Prima di scriverne uno bisogna sapere come l'host
attribuisce i finding ai nodi.

### Chi emette un'impronta ne diventa proprietario

A fine run l'host raccoglie l'uscita `findings` di **ogni** nodo, nell'ordine
dei risultati (topologico, con i giri dei cicli in ordine di elemento: non
cambia quando i rami girano in parallelo), e deduplica per impronta (`services/findings/ingest.go`,
`collectNodes`):

- a parità di impronta vince la gravità **più alta**; a parità di gravità
  resta il primo arrivato, cioè di solito il nodo a monte;
- con il finding vincente l'host salva anche il **nodo** che l'ha emesso
  (`node_id`). Quel nodo ne è il proprietario;
- al run successivo un finding aperto che nessuno riporta si risolve solo se
  il suo proprietario ha "guardato": è stato eseguito con successo e ha
  emesso l'uscita `findings` (vedi [Il ciclo di vita](#il-ciclo-di-vita)).

Riemettere un finding a monte vuol dire quindi poterne prendere la
proprietà, con tre conseguenze:

1. **Gravità più alta: la proprietà passa al nodo a valle.** Da quel momento è
   lui a decidere la risoluzione. Se in un run lo scanner a monte non guarda
   (host giù) ma il nodo a valle gira lo stesso ed emette `findings` (per
   esempio perché ha un secondo ingresso che è arrivato), il finding risulta
   "non visto" da chi guardava e viene **risolto come se fosse corretto**.
2. **Stessa gravità: resta allo scanner**, ma solo per l'ordine di
   esecuzione. Le modifiche fatte dal nodo a valle (titolo, dettaglio,
   evidenze) vanno perse, e un cambio d'ordine nel grafo può spostare la
   proprietà. Non è un comportamento su cui contare.
3. **Gravità più bassa: non arriva mai allo storico.** Vince quella dello
   scanner. Abbassare una gravità riemettendo il finding non funziona.

### I quattro modelli

| Modello | Esempi | Uscita `findings` | Proprietà |
|---|---|---|---|
| Kind derivati nuovi | `risk-score`, `finding-correlate`, `compliance-map`, `vuln-priority-intel`, `sla-breaches@builtin`, `exposure-graph@builtin`, `llm-root-cause`, `fair-quant`, `fp-likelihood`, `cti-ioc-match` | Solo finding di kind propri (`risk`, `correlation`, `compliance`, `ssvc`, `attack-path`…), con le impronte dei finding d'origine in `evidence` | Solo delle impronte derivate. I finding a monte restano dello scanner |
| Riemissione con la stessa impronta e gravità più alta | arricchitori come `kev-check`, `epss` ed `exploit-intel` | I finding arricchiti, stessa terna `(Asset, Kind, Key)` | Passa all'arricchitore per i finding la cui gravità sale |
| Vista pura | `remediation-advisor`, `llm-triage`, `finding-events@builtin`, `findings-report@builtin`, `asset-meta-sync@builtin` (che scrive i metadati degli host, non i finding) | Nessuna (finding-events usa `new`, `resolved`, `reopened`, `changed`, `events`) | Nessuna |
| Trasformazione che lascia passare finding | `finding-filter` | Nessuna: la lista va su `kept` | Nessuna. Un nodo a valle che riemettesse `kept` su `findings` ne diventerebbe proprietario |

**Il modello consigliato è il primo.** Un finding derivato ha un'identità sua
e una storia sua: la issue `kev-exposed/10.0.0.5/22` nasce quando la catena
si forma e si risolve quando uno dei membri sparisce, senza toccare la storia
dei membri. Regole per scriverne uno:

- un kind nuovo, in kebab-case, con la Key documentata nella scheda; il
  punteggio o i conteggi che cambiano a ogni run vanno in `Detail` o
  `Evidence`, non nel titolo (un titolo diverso è un evento "cambiato");
- le impronte dei finding d'origine in `evidence` (`members`), così che la
  console e gli altri nodi li ritrovino;
- ignorare in ingresso i kind derivati, propri e altrui, per non contare due
  volte la stessa cosa. L'elenco dei kind derivati dei plugin inclusi è
  `findingkit.KindDerivati` (oggi `risk`, `correlation`, `compliance`, `sla-breach`, `root-cause`, `attack-path`, `ssvc`, `risk-quant`, `fp-candidate`, `ioc-match`), e `findingkit.Derivato` e
  `findingkit.SenzaDerivati` sono i filtri da usare; un kind derivato nuovo
  va aggiunto lì;
- emettere `findings` solo se l'ingresso è completo. Un ramo a monte che non
  ha guardato non fa scattare il suo edge, e il nodo di analisi gira con i
  soli rami arrivati: i finding derivati che dipendono dal ramo mancante
  verrebbero risolti. I plugin inclusi hanno per questo `expected_inputs`:
  con meno ingressi arrivati non emettono `findings` (i derivati restano
  aperti) e lo dicono in un avviso. Con un solo ingresso il problema non si
  pone: se il ramo non spara, il nodo risulta `SKIPPED` e non guarda.

**Arricchitori che riemettono con gravità più alta** (il caso di `kev-check`
ed `epss`, che alzano la gravità delle CVE in KEV o con EPSS alto):

- stessa terna `(Asset, Kind, Key)`: è lo stesso finding, che diventa
  "cambiato" quando la gravità sale;
- un solo ingresso di finding, o una guardia come `expected_inputs`: con più
  rami, un ramo che non arriva farebbe risolvere i finding di cui
  l'arricchitore è proprietario;
- se la fonte dell'arricchimento non risponde (feed KEV irraggiungibile),
  **non emettere `findings`**: la lista arricchita a metà farebbe risolvere i
  finding di cui l'arricchitore è già proprietario. Passare i finding a valle
  su un'altra porta;
- riemettere tutti i finding del kind arricchito che arrivano, non solo
  quelli cambiati: un finding che torna alla gravità dello scanner torna
  anche allo scanner, ed è giusto così;
- non si può abbassare una gravità: un rischio accettato si segna con il
  triage (`accepted_risk`, vedi [Il triage](#il-triage)), oppure si toglie
  dalla vista dei nodi a valle con `finding-filter`, che lascia intatto lo
  storico.

**Trasformazioni.** I nodi `filter`, `list-ops`, `collect`, `merge` non hanno
un'uscita `findings`: lasciano passare le liste su `out` e non sono mai
proprietari. Un plugin di trasformazione che deve far proseguire dei finding
fa lo stesso, con una porta di nome diverso (tipo `findings`, nome `kept`,
`out`, ...): il tipo serve ai collegamenti, è il **nome** `findings` che
l'host ingerisce.

### Più rami in ingresso

L'engine tiene un valore per porta: due edge sulla stessa porta d'ingresso
non si sommano, ne resta uno. Per analizzare i finding di più scanner:

- porte d'ingresso diverse: i plugin di analisi inclusi hanno `findings`,
  `findings_b` e `findings_c`, e accettano su ognuna una lista di finding,
  una lista di liste (da `collect`) o un oggetto che le contiene (da
  `merge`);
- oppure `merge` (fino a sei rami, porte `a`-`f`) o `collect` (i giri di un
  ciclo) prima del nodo di analisi.

I plugin inclusi deduplicano l'ingresso con la regola dell'host (a parità di
impronta vince la gravità più alta), così vedono gli stessi finding che
finiranno nello storico.

## Relazioni

Un finding dice cosa c'è che non va su un asset; non dice come gli asset sono
collegati. Un workload che gira su un nodo, un servizio esposto da un load
balancer, un'identità che può assumere un ruolo: sono **relazioni**, e servono
a chi ricostruisce i percorsi d'attacco (exposure-graph) partendo da ciò che
gli inventari (k8s-audit, cspm-check) vedono.

Le relazioni viaggiano su una porta convenzionale, come i finding:

| | Valore |
|---|---|
| Nome della porta | `relations` (`findingkit.PortaRelazioni`) |
| Tipo della porta | `relations` (`findingkit.TipoRelazioni`) |
| Contenuto | una lista di oggetti relazione |

Una porta `relations` si collega a un'altra `relations` o a una `any`.
Oltre a passarle ai nodi a valle, l'host le **materializza**: a fine run, per
ogni nodo eseguito con successo che ha emesso la porta (in tutti i giri, se
sta in un ciclo), salva le sue relazioni nella tabella `relations` al posto
di quelle del run precedente (`services/relazioni`). Non hanno un ciclo di
vita come i finding: sono la fotografia dell'ultimo run riuscito del nodo.
Un nodo saltato, fallito o riusato da una ripresa lascia le sue com'erano;
cancellare il nodo o il workflow le cancella. Le rilegge
[exposure-graph](../plugins/exposure-graph.md), che così unisce gli
inventari di workflow diversi.

```json
{
  "src": "5d0e6c7b0c2f4b1e9a8f7d6c5b4a3e2d",
  "dst": "9b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e",
  "type": "runs-on",
  "attributes": {"namespace": "prod"},
  "src_label": "prod/deployment/api",
  "src_kind": "workload",
  "dst_label": "worker-1",
  "dst_kind": "node"
}
```

| Campo | Obbligatorio | Significato |
|---|---|---|
| `src`, `dst` | sì | Impronte dei capi: 32 cifre esadecimali minuscole. Quella di un finding (`Finding.Fingerprint()`, la stessa con cui l'host lo conosce) o quella di un'entità (`findingkit.ImprontaEntita(tipo, id)`) |
| `type` | sì | Tipo della relazione, kebab-case, al massimo 64 caratteri |
| `attributes` | no | Dati dell'arco (porta, protocollo, namespace, permessi): al massimo 32 chiavi e 4 KiB. Niente segreti: è un dato che arriva alla console |
| `src_label`, `dst_label` | no | Etichette leggibili dei capi, al massimo 256 caratteri, senza caratteri di controllo |
| `src_kind`, `dst_kind` | no | Tipo dei capi in kebab-case (`asset`, `service`, `workload`, `image`, `node`, `identity`, `role`, `finding`) |

L'impronta di un'entità è `sha256("entity\x00" + tipo + "\x00" + id in
minuscolo)`, troncata a 16 byte come quella dei finding. Due plugin che
parlano della stessa entità con lo stesso tipo e lo stesso identificativo
producono la stessa impronta, e i loro archi si uniscono nello stesso grafo
senza accordi ulteriori. Per l'identificativo vale la regola dell'asset: per
un asset è l'asset dei suoi finding (`web.example.com`, `10.0.0.5`), per
un'immagine il riferimento come lo scrive container-scan.

I tipi di relazione condivisi, costanti in `findingkit`:

| `type` | Da → a | Esempio |
|---|---|---|
| `exposes` | asset → servizio | `web.example.com` → `web.example.com:443/https` |
| `routes-to` | load balancer, ingress, servizio → servizio o workload | ingress `shop` → `prod/deployment/api` |
| `runs` | workload → immagine | `prod/deployment/api` → `ghcr.io/example/api:1.2` |
| `runs-on` | workload → nodo o host | `prod/deployment/api` → `worker-1` |
| `can-assume` | identità → ruolo | service account `ci` → ruolo `admin` |
| `can-access` | identità o workload → risorsa | `prod/deployment/api` → bucket `backups` |
| `member-of` | asset o utente → gruppo | `10.0.0.5` → `dmz` |
| `has-finding` | entità → finding (impronta del finding) | `ghcr.io/example/api:1.2` → `npm/lodash/CVE-2021-23337` |

L'entità `internet` (tipo `internet`, `findingkit.ImprontaInternet`) è
l'origine dei percorsi d'attacco: un arco da internet
(`findingkit.DaInternet`) dice che il capo di destinazione è raggiungibile
dalla rete pubblica, per esempio `routes-to` verso il service di un load
balancer pubblico o `can-access` verso un bucket leggibile da chiunque.
exposure-graph tratta come internet ogni capo di tipo `internet`.

Per exposure-graph `exposes` e `routes-to` sono archi di raggiungibilità;
`runs` fa ereditare al workload le debolezze dell'immagine; `member-of`
collega i membri di un gruppo; tutti gli altri, compresi quelli che non
conosce, sono archi di controllo, attraversati solo da un'entità
compromessa (vedi la [scheda](../plugins/exposure-graph.md#cosa-fa)).

Un plugin può usare altri tipi in kebab-case: chi non li conosce li disegna
come archi generici. Quelli già in uso: `has-address` (nodo → IP, di
k8s-audit), `runs-as` (workload → service account, di k8s-audit),
`encrypted-by` (segreto → chiave KMS, di cspm-check).

`findingkit` ha gli strumenti per produrle e leggerle:

```go
rs := []findingkit.Relazione{
	findingkit.NuovaRelazione("workload", "prod/deployment/api", findingkit.RelEsegue, "image", ref),
	findingkit.VersoFinding("image", ref, f), // has-finding verso un finding emesso
}
dati[findingkit.PortaRelazioni] = findingkit.RelazioniData(rs)
render := findingkit.RenderGrafo(rs) // per un nodo con UI "graph"

// a valle: stesse forme di Raccogli (lista, collect, merge)
r := findingkit.RaccogliRelazioni(in.Data, findingkit.PortaRelazioni)
// r.Relazioni valide e senza doppioni (stessi src, dst e type),
// r.Scartate, r.Doppioni, r.Oltre (oltre 20000)
```

`RenderGrafo` produce il render della UI `graph` ([02-contract.md](02-contract.md#ui-e-render)):
la console disegna nodi e archi con il loro tipo, fino a 500 nodi e 2000
archi.

## Catalogo dei kind

I kind sono una convenzione condivisa fra plugin: due plugin che trovano la
stessa cosa usano lo stesso kind e la stessa forma di Key, così che il
finding resti uno. La tabella riporta la forma attesa; le Key esatte di ogni
plugin sono nella sua scheda in [../plugins/](../plugins/).

| Kind | Plugin | Asset | Key | Esempio di Key |
|---|---|---|---|---|
| `open-port` | `port-scan`, `nmap-scan` | IP o hostname | `<protocollo>/<porta>` | `tcp/22` |
| `cve` | `cve-lookup`, `shodan-host`, `nuclei-scan` | host della riga di nmap; l'host del bersaglio per `nuclei-scan` | identificativo CVE | `CVE-2024-6387` |
| `tls-certificate` | `tls-check` | host | aspetto del certificato; su una porta diversa da 443 con `:<porta>` | `expiry`, `chain`, `hostname`, `weak-key:8443` |
| `tls-protocol` | `tls-check`, `tls-deep` | host | protocollo accettato (`tls-check`); `<servizio>/<porta>/<versione>` per `tls-deep`, sui servizi STARTTLS e a TLS implicito diversi da HTTPS e per SSLv3 | `tls1.0`, `smtp/25/tls1.0`, `tls/443/ssl3` |
| `tls-cipher` | `tls-deep` | host | `<porta>/<versione>/<suite IANA>`, solo per le suite deboli | `443/tls1.2/TLS_RSA_WITH_3DES_EDE_CBC_SHA` |
| `tls-revocation` | `tls-deep` | host | `<porta>/<controllo>` | `443/revoked`, `636/no-revocation-info`, `443/ocsp-stapling` |
| `http-header` | `http-headers` | `schema://host/percorso`, senza query né credenziali | header in minuscolo, `set-cookie:<nome>`, `https-redirect` | `strict-transport-security` |
| `web-vuln` | `nuclei-scan` | `schema://host[:porta]` più il path della URL, senza barra finale, query né credenziali; l'host per un bersaglio senza schema | `<id del template>` o `<id del template>/<matcher>` | `CVE-2021-41773/lfi`, `git-config` |
| `http-exposure` | `http-exposure` | `schema://host[:porta]` più il path della base, senza barra finale né query | percorso controllato | `/.git/HEAD`, `/.env`, `/actuator/heapdump` |
| `content-discovery` | `content-discovery` | `schema://host[:porta]` più il path della base, senza barra finale né query | percorso trovato, relativo alla base, con la barra finale per le directory | `/admin/`, `/.env`, `/admin/backup.zip` |
| `web-misconfig` | `web-misconfig` | `schema://host[:porta]` più il path della URL, senza barra finale né query | controllo; `directory-listing:<percorso>` per il listing | `cors-reflected-origin`, `trace-enabled`, `security-txt`, `directory-listing:/uploads/` |
| `web-technology` | `web-fingerprint` | `schema://host[:porta]` della pagina finale | nome della tecnologia nella tabella delle firme | `nginx`, `wordpress`, `jquery`, `cloudflare` |
| `eol-software` | `web-fingerprint` | `schema://host[:porta]` della pagina finale | `<prodotto>/<ciclo>` di endoflife.date; mai senza versione | `nginx/1.18`, `php/7.4`, `jquery/1` |
| `js-secret` | `js-secrets` | `schema://host[:porta]` del sito | `<regola>/<impronta>` (`secretmask.Chiave`) | `github-pat/3f2a9c0d1e4b`, `aws-secret-access-key/9b8c7d6e5f4a` |
| `source-map` | `js-secrets` | `schema://host[:porta]` del sito | `sourcemap/<percorso>`; `sourcemap/<host><percorso>` per una mappa su un CDN | `sourcemap/static/js/main.3f2a.js.map` |
| `auth-surface` | `auth-surface` | `schema://host[:porta]` più il path della base, senza barra finale né query | `login<path>/<controllo>` (path della pagina di login senza la barra finale, vuoto per la radice), `admin/<prodotto>/exposed` | `login/admin/login/http`, `login/no-csrf`, `admin/phpmyadmin/exposed` |
| `jwt` | `auth-surface` | come `auth-surface` | `<sorgente>/<controllo>`; sorgente `cookie:<nome>`, `page:<path>` o `token_env` | `cookie:session/alg-none`, `page:/login/no-exp`, `token_env/alg-hs256` |
| `oauth-config` | `oidc-audit` | issuer atteso: `schema://host[:porta]/path`, senza barra finale | `<host dell'issuer o dei metadata SAML>/<controllo>`; `/<kid>` o `/<sha256[:12]>` per chiavi e certificati | `sso.example.com/alg-none`, `sso.example.com/jwks-weak-key/rsa1`, `sso.example.com/saml-http-endpoint` |
| `api-exposure` | `api-surface` | `schema://host[:porta]` del sito | `spec<percorso della spec>`, `op-unauth/<METODO><template>`, `server-http/<host>`, `server-staging/<host>`, `server-internal/<host>`, `graphql/introspection`, `graphql/ide`, `docs-ui<percorso>` | `spec/openapi.json`, `op-unauth/DELETE/users/{id}`, `graphql/introspection` |
| `dast-alert` | `zap-baseline` | `schema://host[:porta]` del sito, senza la porta di default | `<id ZAP>/<modello di path>`: alertRef della regola passiva (o pluginid) e path con i segmenti variabili sostituiti (`{n}`, `{uuid}`, `{hex}`, `{token}`, `{date}`), senza query; `<id ZAP>/*` con `group_by: alert` | `10038/`, `10020-1/account/{n}`, `10003/static/js/jquery.min.js`, `10202/*` |
| `dns-mail` | `dns-mail` | dominio | controllo | `spf`, `spf-all`, `spf-lookups`, `dmarc`, `mx`, `caa`, `mta-sts` |
| `dns-audit` | `dns-audit` | dominio (apice della zona) | controllo; `<controllo>/<nameserver>` per i controlli fatti su ogni nameserver | `axfr/ns1.example.net`, `open-resolver/ns2.example.net`, `lame/ns3.example.org`, `single-ns`, `ns-same-network`, `wildcard`, `dnssec`, `dnssec-ds`, `dnssec-signature` |
| `change-watch` | `change-watch` | host (`tls`), nome (`dns`), `schema://host[:porta]` (`http`) | l'`id` dell'oggetto, o `<tipo>/<oggetto>` | `tls/www.example.com:443`, `dns/example.com/A,MX`, `http/https://www.example.com/login` |
| `domain` | `rdap-domain` | dominio registrato (punycode, minuscolo) | controllo | `expiry`, `dnssec`, `transfer-lock` |
| `ssh-algorithm` | `ssh-audit` | host | `<categoria>/<algoritmo>` (`kex`, `hostkey`, `cipher`, `mac`), oppure `banner`, `kex/strict-kex-missing` | `kex/diffie-hellman-group1-sha1` |
| `db-exposure` | `db-exposure` | host | `<servizio>/<porta>` | `redis/6379`, `kubelet/10250` |
| `cloudnative-exposure` | `cloudnative-exposure` | host | `<servizio>/<controllo>`; `<servizio>/detected` per il servizio raggiungibile | `kube-apiserver/anonymous-access`, `ray/dashboard-exposed`, `grafana/detected` |
| `package-vuln` | `osv-lookup`, `container-scan`, `winrm-inventory` | host dell'inventario, applicazione della SBOM, riferimento dell'immagine | `<ecosistema>/<pacchetto>/<id vulnerabilità>`; per `winrm-inventory` `windows/<release>/<CVE>` dalla FixedBuild di MSRC | `Debian/openssl/CVE-2024-0727`, `npm/lodash/CVE-2021-23337`, `windows/server-2022/CVE-2024-38063` |
| `image-trust` | `image-trust` | riferimento dell'immagine come indicato (o `asset` della config) | controllo; `mutable-tag/<tag>` per il tag, `base-eol/<prodotto>` con lo slug di endoflife.date | `unsigned`, `signature-identity-mismatch`, `no-provenance`, `mutable-tag/latest`, `base-eol/debian` |
| `license-policy` | `sbom-generate` | riferimento dell'immagine (o `asset` della config) | `<licenza SPDX>/<purl senza versione>`; `NOASSERTION/...` per un componente senza licenza | `AGPL-3.0-only/pkg:npm/ghostscript-js`, `NOASSERTION/pkg:npm/@acme/mystery` |
| `subdomain` | `subdomain-enum` | dominio interrogato | nome completo del sottodominio | `dev.example.com` |
| `subdomain-takeover` | `subdomain-takeover` | sottodominio controllato | id del servizio del catalogo, `dangling-cname` fuori catalogo | `github-pages`, `azure-websites`, `dangling-cname` |
| `dangling-dns` | `dangling-dns` | nome controllato (per `ns/` l'apice della zona delegata) | `a/<ip>`, `ns/<nameserver>`, `mx/<server di posta>` | `a/3.5.1.10`, `ns/ns1.dead-dns.net`, `mx/mail.expired-mail.com` |
| `edge-exposure` | `edge-shield` | nome esaminato | `origin-bypass/<ip>`, `mixed-edge/<provider>`, `no-waf` | `origin-bypass/198.51.100.20`, `mixed-edge/cloudflare`, `no-waf` |
| `shadow-asset` | `surface-scope` | il nome o l'IP fuori inventario | `name/<fqdn>` o `ip/<indirizzo>` | `name/dev.example.com`, `ip/203.0.113.40` |
| `netblock-asset` | `netblock-recon` | il seme: `AS<numero>`, CIDR o IP | `ip/<indirizzo>` | `ip/203.0.113.10` |
| `ct-certificate` | `ct-monitor` | dominio sorvegliato | `<issuer-ski>/<serial>`: Authority Key Identifier e numero di serie in esadecimale minuscolo | `a84a6a63047dddbae6d139b7a64565eff3a8eca1/3a1f09c2b4e5d6` |
| `lookalike-domain` | `lookalike-domains` | dominio proprio (registrabile) | il dominio simile in punycode, minuscolo | `exmple.com`, `xn--xample-2of.com` |
| `reputation` | `dnsbl-check` | IP o dominio | `dnsbl/<lista>` | `dnsbl/zen.spamhaus.org` |
| `exposure` | `asn-lookup` | IP | `geo/asn` | `geo/asn` |
| `threat-intel` | `threat-intel`, `greynoise`, `tls-deep` | IP o dominio | `<fonte>/<tipo>`; `sslbl/certificate`, con `:<porta>` fuori dalla 443, per `tls-deep` | `urlhaus/domain`, `threatfox/ip`, `abuseipdb/ip`, `virustotal/domain`, `greynoise/ip`, `sslbl/certificate` |
| `internet-exposure` | `shodan-host` | IP | `<trasporto>/<porta>` | `tcp/443` |
| `breach-exposure` | `breach-check` | dominio | nome della violazione in HIBP | `Adobe`, `LinkedIn` |
| `stealer-exposure` | `leak-exposure-monitor` | dominio | `stealer-logs/<ambito>`, ambito `email-domain` (account del dominio) o `website-domain` (credenziali per il sito); i conteggi solo in evidence | `stealer-logs/email-domain`, `stealer-logs/website-domain` |
| `code-leak` | `leak-exposure-monitor` | il termine cercato (un dominio in minuscolo) | `github/<proprietario>/<repository>` in minuscolo; `github/total` con `granularity: term` | `github/terzo/esempio`, `github/total` |
| `cloud-exposure` | `cloud-inventory` | risorsa cloud: `s3://<bucket>` | `<servizio>/<controllo>` | `s3/public-access-block`, `s3/public-policy` |
| `smtp` | `smtp-check` | host | controllo | `banner`, `starttls-missing`, `auth-cleartext`, `vrfy-enabled`, `open-relay` |
| `ftp` | `ftp-check` | host | controllo | `banner`, `anonymous-login`, `cleartext-only` |
| `snmp` | `snmp-check` | host | `community/<nome>`; `community/custom-<impronta>` per le community non di default | `community/public` |
| `service-banner` | `banner-grab` | host | `<protocollo>/<porta>`, come `open-port` | `tcp/22` |
| `ntp` | `ntp-check` | host | controllo | `mode6-readvar`, `mode7-monlist` |
| `smb` | `smb-audit` | host | `smb/<controllo>` | `smb/service`, `smb/v1`, `smb/signing-not-required`, `smb/encryption-unsupported`, `smb/null-session` |
| `os-eol` | `smb-audit`, `ad-ldap-audit`, `ssh-host-inventory`, `winrm-inventory` | host (per `ad-ldap-audit` il nome DNS del computer) | `os-eol/windows/<build>`; `os-eol/<prodotto>/<ciclo>` di endoflife.date per Linux | `os-eol/windows/10.0.19045`, `os-eol/debian/10`, `os-eol/centos/7` |
| `host-config` | `ssh-host-inventory`, `winrm-inventory` | host | controllo; `sshd/<direttiva>` per la configurazione effettiva di sshd; `windows/<controllo>`, con `/<profilo>` o `/<lettera del volume>` per firewall e BitLocker | `security-updates-pending`, `reboot-required`, `sshd/permit-root-login`, `sshd/password-authentication`, `windows/defender-realtime-off`, `windows/firewall-disabled/public`, `windows/bitlocker-off/c`, `windows/wdigest-cleartext` |
| `identity` | `ad-ldap-audit` | dominio; il nome DNS del computer per `ad/laps-missing` | `ldap/<controllo>`, `ad/<controllo>`, `ad/pso/<nome>/<controllo>`, `ad/account/<sam>/<controllo>` (sAMAccountName in minuscolo), `ad/accounts/<controllo>` con `aggregate_accounts` | `ldap/anonymous-search`, `ad/krbtgt-age`, `ad/password-policy/min-length`, `ad/account/svc-sql/user-spn`, `ad/laps-missing` |
| `endpoint-coverage` | `endpoint-coverage` | host come arriva in ingresso | `edr/<controllo>` o `mdm/<controllo>` | `edr/missing`, `edr/stale`, `edr/av-disabled`, `mdm/noncompliant` |
| `remote-access` | `remote-access-audit` | host | `<servizio>/<controllo>`; con `:<porta>` fuori dalla porta standard | `rdp/nla-not-required`, `rdp/standard-security`, `vnc/no-auth`, `vnc/weak-auth:5901`, `telnet/cleartext`, `x11/open-access` |
| `lan-service` | `lan-discovery` | IP del dispositivo (o l'hostname indicato come bersaglio) | `<protocollo>/<controllo>` | `nbns/enabled`, `mdns/unicast-response`, `ssdp/exposed`, `upnp/igd-exposed`, `wsd/exposed`, `llmnr/query-emitted`, `nbns/query-emitted` |
| `bmc` | `printer-bmc-audit` | host | `ipmi/<controllo>` o `redfish/<controllo>` | `ipmi/v1.5-enabled`, `ipmi/anonymous-login-enabled`, `ipmi/rakp-exposure`, `ipmi/cipher-zero-advertised`, `redfish/unauthenticated-access` |
| `printer` | `printer-bmc-audit` | host | `ipp/<controllo>`; `raw-<porta>-open` per la porta raw | `ipp/service`, `ipp/no-tls`, `ipp/no-authentication`, `raw-9100-open` |
| `ot-service` | `ot-identify` | host | `<protocollo>/<porta>`, protocollo fra `modbus`, `s7`, `enip`, `dnp3`, `iec104`, `opcua`, `fox`, `codesys`, `pcworx`, `fins`, `srtp`, `hart-ip`, `proconos`, `crimson`, `melsec` | `modbus/502`, `s7/102`, `enip/44818`, `dnp3/20000` |
| `iac-misconfig` | `iac-scan` | URL del repository (senza `.git`) o `asset` della config | `<check>/<file>/<risorsa>` (riga e commit solo in evidence) | `AWS-0086/infra/s3.tf/aws_s3_bucket.logs`, `DS-0002/Dockerfile` |
| `code-secret` | `iac-scan`, `repo-scan` | come `iac-misconfig` | `<regola>/<file>/<impronta>` (`secretmask`); per `repo-scan` anche i segreti rimasti solo nella storia recente (commit in evidence) | `aws-access-key-id/deploy/.env/3f2a9c0d1e4b`, `github-pat/.env/da6666163a06` |
| `sast` | `repo-scan` | URL del repository (senza `.git`) o `asset` della config | `<regola>/<file>/<impronta delle righe>`: sha256[:12] delle righe trovate con gli spazi normalizzati, la riga in evidence | `checkmate-python-yaml-unsafe-load/src/app.py/118300808fa1` |
| `scanner-vuln` | `scanner-import` | IP o nome dell'host (Nessus, Greenbone, Qualys); `schema://host[:porta]` (Burp); il repository (SARIF) | `<fonte>/<id del controllo>`; per SARIF `<strumento>/<ruleId>/<file>`. Porte, percorsi e righe in evidence, le CVE in `evidence.cves` | `nessus/97833`, `greenbone/1.3.6.1.4.1.25623.1.0.117777`, `qualys/38173`, `burp/5244416`, `semgrep-oss/js.xss/app/views.js` |
| `cloud-misconfig` | `scanner-import` (Prowler) | la risorsa cloud (ARN, ID); l'`asset` della config se indicato | `<prodotto>/<check>`; con `asset` fissato `<prodotto>/<check>/<risorsa>` | `prowler/s3_bucket_level_public_access_block` |
| `k8s-misconfig` | `scanner-import` (kubescape, trivy k8s) | il cluster | `kubescape/<controllo>/<risorsa>`, `trivy/<ID>/<namespace>/<kind>/<nome>` | `kubescape/C-0057/apps/v1/shop/Deployment/api`, `trivy/KSV001/default/Deployment/nginx` |
| `k8s-misconfig` | `k8s-audit` | `k8s://<cluster>` | `<check>/<namespace>/<kind>/<nome>[/<container>]`, kind in minuscolo, `_` come namespace delle risorse del cluster | `privileged/shop/deployment/api/api`, `no-network-policy/shop/namespace/shop`, `cluster-admin-binding/_/clusterrolebinding/ci-admin` |
| `cloud-misconfig` | `cspm-check` | `aws://<account>`, `azure://<subscription>` | `<check>/<regione>/<risorsa>`; regione `global` per IAM e i controlli d'account, risorsa `<resource group>/<nome>` su Azure | `sg-admin-port-open/eu-west-1/sg-0abc`, `iam-user-mfa/global/alice`, `storage-min-tls/westeurope/rg-prod/sa1` |
| `secrets-posture` | `cspm-check` (modulo secrets) | come `cloud-misconfig` | `<check senza secrets.>/<regione>/<risorsa>` (nome del segreto, id della chiave KMS, `<resource group>/<vault>`) | `rotation-disabled/eu-west-1/prod/db`, `kms-rotation/eu-west-1/1234abcd-12ab-34cd-56ef-1234567890ab`, `keyvault-purge-protection/westeurope/rg-prod/kv1` |
| `node-benchmark` | `scanner-import` (kube-bench) | il nodo (`asset` della config) | `cis-<numero del controllo>` | `cis-4.2.1` |
| `stale-ci` | `cmdb-import` | l'host del CI | `cmdb/stale/<id del CI>`, solo dopo `stale_after` assenze consecutive dalla discovery | `cmdb/stale/0123456789abcdef0123456789abcdef`, `cmdb/stale/web01.example.com` |
| `registry-misconfig` | `registry-audit` | host del registry (`docker.io` per Docker Hub, `<account>.dkr.ecr.<regione>.amazonaws.com`, `ghcr.io`, ...) | `<check>/<repository>`; `<check>/*` per i controlli sull'intero registry | `public/acme/api`, `mutable-tags/prod-api`, `scan-on-push-disabled/progetto/app`, `anonymous-catalog/*`, `admin-user-enabled/*` |
| `risk` | `risk-score` | host | `asset-score` (uno per asset) | `asset-score` |
| `correlation` | `finding-correlate` | host; la CVE per `cve-spread`; `secret/<impronta>` per `secret-in-production` | `<regola>/<host>`, `<regola>/<host>/<porta>`, `<regola>/<CVE>`, `<regola>/secret/<impronta>` | `kev-exposed/10.0.0.5/22`, `cve-spread/CVE-2024-6387`, `secret-in-production/secret/3f2a9c0d1e4b` |
| `root-cause` | `llm-root-cause` | `workflow` (config `asset`): un cluster attraversa più asset | `<ancora>/<valore>`; ancora `package` (`<ecosistema>/<pacchetto>`), `cve`, `config` (`<kind>/<key>`), `owner` | `package/Debian:12/openssl`, `cve/CVE-2024-6387`, `config/http-header/strict-transport-security`, `owner/team-web` |
| `fp-candidate` | `fp-likelihood` | quello del finding d'origine | `<kind>/<key>` del finding d'origine (`<kind>/<impronta>` se più lungo di 400 caratteri); l'impronta d'origine in `evidence.origin_fingerprint` | `cve/CVE-2024-6387`, `package-vuln/Debian:12/openssh/CVE-2024-6387` |
| `risk-quant` | `fair-quant` | host | `annualized-loss` (uno per asset quantificato); gli importi P10-P90 solo in dettaglio ed evidence | `annualized-loss` |
| `sla-breach` | `sla-breaches@builtin` | quello del finding in ritardo | impronta del finding in ritardo | `3f2a9c0d1e4b5a6978c1d2e3f4a5b6c7` |
| `attack-path` | `exposure-graph@builtin` | host del bersaglio; l'etichetta per un'entità senza host | `<impronta dell'entry point>/<impronta del bersaglio>` (`findingkit.ImprontaEntita`) | `5d0e6c7b0c2f4b1e9a8f7d6c5b4a3e2d/9b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e` |
| `compliance` | `compliance-map` | `workflow` (config `scope`); l'host con `granularity: asset` | `<framework>/<controllo>` | `cis/7.7`, `iso27001/A.8.8`, `nis2/21(2)(h)` |
| `ssvc` | `vuln-priority-intel` | quello dei finding d'origine | identificativo CVE; la decisione sta in titolo ed evidence | `CVE-2024-6387` |
| `vendor-advisory` | `csaf-advisory` | asset dell'elemento dell'inventario (host del servizio, asset del pacchetto o della voce manuale) | `<publisher>/<tracking_id>`, publisher è l'host del namespace CSAF senza `www.`; le CVE in `evidence.cves` | `siemens.com/SSA-123456`, `redhat.com/RHSA-2024:1234` |
| `ioc-match` | `cti-ioc-match` | asset su cui l'osservabile è stato visto | `<piattaforma>/<tipo>/<valore>`, tipo fra `ip`, `domain`, `x509-sha256`, `x509-sha1`, `jarm`, `ja4`, `ja4s`, `ja3s`, `ja3` | `misp/ip/203.0.113.7`, `taxii/domain/evil.example`, `opencti/x509-sha256/ab12…` |
| `ransomware-victim` | `ransomware-watch` | dominio osservato; la ragione sociale per un bersaglio senza dominio | `<fonte>/<gruppo>/<annuncio>` (gruppo e annuncio in slug; l'annuncio è l'id della fonte o il nome della vittima) | `ransomware.live/lockbit3/abc123`, `ransomlook/medusa/shop-example-org` |

Le Key esatte, con gravità e significato, sono nella scheda di ogni plugin in
[../plugins/](../plugins/).

Un kind nuovo si aggiunge quando nessuno di questi descrive il finding: in
kebab-case, al singolare, con la forma della Key documentata nella scheda del
plugin.

### Le CVE di un finding

Gli arricchitori `kev-check`, `epss-score` ed `exploit-intel` leggono le CVE
di un finding con `enrich.CVEsDi` (`plugins/enrich`), e arricchiscono solo i
finding da cui ne ricavano almeno una:

| Kind | Da dove si leggono le CVE |
|---|---|
| `cve` | la Key |
| `package-vuln` | l'ultimo segmento della Key (`Debian/openssl/CVE-2024-0727`) |
| `scanner-vuln`, `vendor-advisory`, `ssvc` | la Key se è una CVE, poi la lista `evidence.cves`, nell'ordine, al massimo 50 |

Solo la forma canonica `CVE-AAAA-NNNN` conta; doppioni e valori di altro tipo
sono ignorati. Un plugin che emette uno di questi kind e conosce le CVE le
mette quindi in `evidence.cves` come lista di stringhe, e gli arricchitori si
applicano da soli: una regola di scanner con più CVE (Nessus, un advisory
CSAF) entra nel KEV se ci entra una qualunque, prende l'EPSS più alto e
somma gli exploit di tutte. Quando le CVE sono più di una, l'evidence
dell'arricchitore dice quale ha deciso (`kev.cveID`, `epss.cve`).
`evidence.cves` negli altri kind non viene letto: un `open-port` resta un
`open-port`.

### Le Key dei segreti

I plugin che trovano segreti costruiscono la Key con `secretmask.Chiave`
(`plugins/secretmask`): `<regola>/.../<impronta>`, dove l'impronta sono le
prime 12 cifre esadecimali di SHA-256 con separazione di dominio del segreto
normalizzato. È uguale in tutti i plugin, quindi lo stesso segreto trovato
nel bundle JS e nel repository si correla per impronta. Il segreto non va
mai in Key, titolo, evidence, result, log o errori: in evidence vanno
`secretmask.Evidenza` (valore mascherato, impronta, ruleset e versione), nei
testi `secretmask.Redigi`, e i test lo verificano con `secretmask.Trapela`.
