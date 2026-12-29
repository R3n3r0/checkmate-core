# 2. Il contratto

Riferimento: `plugincontract/contract.go`. Il package dipende solo dalla
standard library, perché fa parte dell'ABI condivisa con i plugin `.so`.

```go
type Plugin interface {
    Manifest() plugincontract.Manifest
    Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error)
}
```

- `Manifest()` deve essere deterministico e senza effetti collaterali. L'host
  lo legge una volta al caricamento e a ogni riavvio del processo, e lo tiene
  in cache.
- `Execute()` riceve la config del nodo e i dati arrivati sulle porte
  d'ingresso, e ritorna i dati per le porte d'uscita più il payload per la UI.
  Nel runtime subprocess le chiamate arrivano allo stesso processo, una alla
  volta; un plugin `.so` invece può ricevere più chiamate **insieme** (vedi
  [Esecuzione parallela](#esecuzione-parallela)).

## Manifest

| Campo Go | JSON | Tipo | Significato | Chi lo controlla |
|---|---|---|---|---|
| `Name` | `name` | string | Nome del plugin. Il plugin caricato prende l'ID `nome@runtime` (es. `port-scan@subprocess`) | Registry: non vuoto e ID unico. Al riavvio del processo deve restare uguale |
| `Version` | `version` | string | Versione del plugin, libera (si usa il semver: `0.1.0`) | Al riavvio deve restare uguale, altrimenti il riavvio fallisce |
| `APIVersion` | `api_version` | int | Versione del contratto. Va messo `plugincontract.APIVersion` | Host: diverso da quello dell'host → plugin rifiutato (anche nell'handshake) |
| `Category` | `category` | string | Una delle costanti `Category*` | Nessuno: è un'etichetta per la console |
| `Description` | `description` | string | Una riga per la console | — |
| `ConfigSchema` | `config_schema` | JSON | JSON Schema della config del nodo: la console ne genera il form | Nessuno: l'host **non** valida la config contro lo schema |
| `Inputs` | `inputs` | `[]Port` | Porte d'ingresso | Flow, alla creazione del workflow: edge verso porte esistenti, tipi compatibili, porte `required` collegate |
| `Outputs` | `outputs` | `[]Port` | Porte d'uscita | Flow: edge da porte esistenti |
| `UI` | `ui` | `ResultUI` | Come la console mostra il risultato | — |
| `Requires` | `requires` | `[]string` | Comandi di sistema che servono al plugin (es. `nmap`) | Host, dopo l'handshake: devono esistere ed essere eseguibili nel rootfs del plugin, altrimenti il plugin non viene caricato |
| `Capabilities` | `capabilities` | `[]string` | Capability Linux che servono al plugin: solo `CAP_NET_BIND_SERVICE` e `CAP_NET_RAW` | Host, all'installazione: una capability fuori elenco rifiuta il plugin. Le altre il plugin le riceve solo se un amministratore le concede ([05-sandbox.md](05-sandbox.md#capability-per-plugin)) |
| `Collects` | `collects` | bool | Il nodo chiude un'iterazione: gira una volta alla fine e riceve liste | Engine del flow |
| `State` | `state` | bool | Il plugin usa lo [stato persistente](#stato-persistente) del nodo: riceve `Input.State` e può restituire `Output.State` | Service dei workflow: senza la dichiarazione un `Output.State` fa fallire il nodo |
| `Context` | `context` | `[]string` | Contesti in sola lettura chiesti all'host oltre ai dati delle porte; oggi solo `asset_meta` ([Contesto asset_meta](#contesto-asset_meta)) | Registry: i valori sconosciuti vengono tolti |
| `NetguardProxy` | `netguard_proxy` | bool | Il plugin lancia strumenti che fanno rete da soli e chiede un proxy netguard per ogni esecuzione: la URL arriva in `Input.Proxy` ([05-sandbox.md](05-sandbox.md#proxy-netguard-per-gli-strumenti-esterni)) | Host: avvia e chiude il proxy attorno a ogni Execute |
| `RawNetwork` | `raw_network` | bool | Il plugin fa rete anche fuori da netguard: socket raw, pacchetti costruiti a mano, strumenti esterni lanciati senza il proxy netguard (nmap). Gli [ambiti autorizzati](#ambiti-autorizzati-e-netguard) non valgono per quelle connessioni | Policy: con il team in `applica` il nodo parte solo se il controllo preventivo dei bersagli è pulito, altrimenti regola `bersagli:fuori-da-netguard` |
| `Effects` | `effects` | `[]Effect` | Cosa fa il plugin fuori dal suo processo: reti, disturbo del bersaglio, dati di tutti, scritture esterne, segreti ([Effetti](#effetti)) | Registry: valori sconosciuti e doppioni tolti, `none` insieme ad altri scartato. Senza effetti il plugin si tratta come `net:public` + `net:private` + `intrusive`. Lo usano l'accesso dei team (`reads:all-data`) e la policy; chi fa più di quanto dichiara lo fermano netguard e il sandbox |

### Name

Il nome è kebab-case per convenzione (`port-scan`, `nmap-scan`,
`baseline-diff`); `cmd/plugin-new` lo impone. È l'identità del plugin: due
plugin con lo stesso nome e lo stesso runtime non possono essere caricati
insieme, e installare di nuovo un plugin già caricato non fa nulla (ritorna
il record esistente). Cambiare nome vuol dire creare un plugin nuovo: i
workflow esistenti referenziano `nome@runtime` in `plugin_id`.

### Category

| Costante | Valore | Uso |
|---|---|---|
| `CategoryScan` | `scan` | Scansioni di rete o di servizio |
| `CategoryHealthcheck` | `healthcheck` | Raggiungibilità, stato di un servizio |
| `CategoryExploit` | `exploit` | Verifica attiva di una vulnerabilità |
| `CategoryWebAppScan` | `webappscan` | Scansione di applicazioni web |
| `CategoryInventory` | `inventory` | Import di asset e baseline |
| `CategoryDiff` | `diff` | Confronto con un baseline o con degli attesi |
| `CategoryAlert` | `alert` | Allarmi e notifiche |
| `CategoryLLM` | `llm` | Nodi LLM che instradano |
| `CategoryTransform` | `transform` | Adattamento dei dati fra un plugin e l'altro |

### ConfigSchema

Un JSON Schema di tipo `object`. La console (`web/app.js`, `SchemaForm`) usa
solo `properties` e `required`, e per ogni proprietà:

| Chiave | Effetto nel form |
|---|---|
| `type: string` | Campo di testo |
| `type: integer` / `number` | Campo numerico |
| `type: boolean` | Checkbox |
| `type: array` | Testo separato da virgole; `items.type` decide se gli elementi sono numeri (`integer`, `number`, il default) o stringhe |
| `enum` | Select con quei valori |
| `format: textarea` | Area di testo multiriga con "carica da file" |
| `title`, `description` | Etichetta e suggerimento |
| `default` | Valore iniziale **solo** delle select; negli altri campi è documentazione |
| `required` | Asterisco accanto all'etichetta |

Oggetti annidati, `minimum`/`maximum`, `pattern` e simili non hanno effetto
nel form e non vengono verificati da nessuno: restano utili come
documentazione, e i limiti vanno controllati in `Execute`. Una config arriva
anche da `POST /api/plugins/execute` e da `POST /api/workflows` senza passare
dalla console: il plugin deve trattarla come input non fidato. I default si
applicano nel codice: un campo assente arriva assente.

Esempio (`plugins/portscan`):

```json
{
  "type":"object",
  "properties":{
    "host":{"type":"string","title":"Host","description":"IP o hostname. Vuoto = preso dal nodo a monte"},
    "ports":{"type":"string","title":"Porte","default":"top20","description":"Numeri, intervalli e insiemi: 22,80,443 · 8000-8100 · top20 · top100 · web · db"},
    "concurrency":{"type":"integer","title":"Parallelismo","default":64,"maximum":1024},
    "retries":{"type":"integer","title":"Ritentativi","default":0,"minimum":0,"maximum":5}
  }
}
```

#### x-target: i campi che indicano un bersaglio

`x-target` su una proprietà (o sui suoi `items`, anche annidata) dice che il
campo indica dove il plugin si collega. Lo leggono la policy (il controllo
dei bersagli per team, [DESIGN-POLICY.md](../DESIGN-POLICY.md) §6 passo 6) e
l'agente (il perimetro `targets`): un valore fuori dagli ambiti del team, o
che non si riduce in modo univoco a un host, ferma il nodo.

```json
"host":    {"type":"string", "x-target":"host"},
"origins": {"type":"array", "items":{"type":"string"}, "x-target":"host"},
"image":   {"type":"string", "x-target":"image"},
"notify":  {"type":"string", "x-target":"email"}
```

| Tipo | Valori | Cosa controlla la policy |
|---|---|---|
| `host` (default) | hostname con almeno un punto o `localhost`, IP, `[v6]`, `host:porta`, `[v6]:porta`, rete CIDR, URL | l'host o la rete |
| `url` | URL con schema noto (`http`, `https`, `ldap(s)`, `ssh`, `smtp`, `ftp`, `tcp`…), o host con percorso | l'host |
| `cidr` | rete CIDR con un indirizzo (`10.0.0.0/24`), o un indirizzo | la rete |
| `hostport` | `host:porta`, `[v6]:porta` | l'host |
| `domain` | un nome di dominio | il nome |
| `registry` | host o URL di un registry di container | l'host |
| `image` | `[registry/]repository[:tag][@digest]` | il registry: il primo segmento se contiene `.` o `:` o è `localhost`, altrimenti `docker.io` |
| `email` | un indirizzo di posta: un destinatario, non un bersaglio di rete | niente (l'agente ne controlla il dominio) |

Tutti i tipi tranne `image` ed `email` si leggono con lo stesso parser
(`policy.BersaglioDi`): il tipo documenta cosa il plugin si aspetta, ma un
valore ambiguo lo è in qualunque campo. Un tipo sconosciuto vale `host`.
Sono ambigui, e fermano il nodo in `applica`: credenziali in una URL o `@`
fuori da `mailto:` (`ok.example.com:1@evil.com`), `nome/N`, porte non
numeriche, zone IPv6 (`%eth0`), `*`, `|`, `\`, spazi e caratteri di
controllo dentro il valore, nomi di una sola etichetta (`intranet`), IP in
forme non canoniche (`2130706433`, `0x7f.1`), schemi sconosciuti. Una
stringa può elencare più voci separate da virgole, punti e virgola o spazi.

**Quando dichiararlo.** Ogni plugin `net:private` lo dichiara su ogni campo
della config da cui sceglie un host, un indirizzo, una rete, una URL o un
registry a cui collegarsi, anche se il nome sembra già dirlo. Senza
`x-target` la policy riconosce il campo solo dal nome (`host`, `url`,
`target`, `cidr`, `*_host`, `base_url`, `image`, `registry`… in
`services/policy/bersagli.go`), e un nome che non è nel vocabolario
(`origins`, `peer`, `dest`) non si controlla: il plugin esce dall'ambito
senza che nessuno lo veda. Non va sui campi che non sono destinazioni:
etichette, filtri, nomi da cercare in un servizio di terzi a host fisso (un
plugin solo `net:public` non si controlla comunque). `email` serve a dire
che un campo con un nome da bersaglio è un destinatario. Il valore di un
campo `x-target` va letto nel plugin come lo legge la policy: una URL con
`url.Parse` (rifiutando le credenziali), un host senza aggiungere maschere o
risolvere nomi di una sola etichetta.

Dagli ingressi la policy legge i campi `asset`, `host`, `ip`, `target`,
`hostname`, `url`, `urls`, `address`, `addr`, `repo_url`, `subdomains` e
quelli indicati dai `*_path` della config (l'ultimo segmento del percorso),
senza badare alle maiuscole, e le stringhe sulle porte con un nome da
bersaglio. Un plugin che legge un host da un altro campo degli ingressi lo
fa scegliere con un `*_path`. Per un plugin `writes:external` gli ingressi
non si leggono (sono finding da inoltrare): si collega a ciò che dice la
sua config.

Prima di passare la config al plugin l'host ne riporta le chiavi ai nomi
delle proprietà dello schema (`properties` e `items`, a ogni livello),
quando corrispondono con `strings.EqualFold` come fa `encoding/json`:
`HOST` o `hoſt` arrivano come `host`. Una chiave che così ne doppia
un'altra fa fallire il nodo. Le chiavi che non sono nello schema arrivano
come sono: un campo che il plugin legge va dichiarato nello schema.

### Porte

```go
type Port struct {
    Name        string `json:"name"`
    Type        string `json:"type"`
    Description string `json:"description,omitempty"`
    Required    bool   `json:"required,omitempty"`
    RequiresApproval bool `json:"requires_approval,omitempty"`
    Discovery   bool   `json:"discovery,omitempty"`
}
```

- `Name` è la chiave in `Input.Data` (per gli ingressi) e in `Output.Data`
  (per le uscite). Unico fra le porte dello stesso lato.
- `Type` è un'etichetta logica. Un edge è ammesso se i due tipi sono uguali
  o se uno dei due è `any` (`plugincontract.TypeAny`). L'unica eccezione è
  `unscoped` (`plugincontract.TypeUnscoped`), che si collega solo a un'altra
  porta `unscoped` e mai a una `any`. Non c'è altro: niente sottotipi, niente
  conversioni automatiche. Il controllo avviene alla creazione e
  all'aggiornamento del workflow, non a runtime
  (`plugincontract.PortTypesCompatible`).
- `Required` su un ingresso: il workflow viene rifiutato se la porta non è
  collegata. Non garantisce che a runtime arrivi un valore (il nodo a monte
  può non produrlo, e allora il nodo non parte). Sulle uscite non ha effetto.
- `RequiresApproval` su un ingresso: il dato può arrivare solo dall'uscita
  `approved` di [approval-gate@builtin](../plugins/approval-gate.md). Serve
  alle azioni con effetti che devono partire dopo la decisione di una
  persona (le pull request di [remediation-pr](../plugins/remediation-pr.md)).
  Lo garantisce l'host in due punti: il workflow che collega la porta a un
  altro nodo, o a un'altra uscita del gate, viene rifiutato alla creazione;
  a ogni esecuzione l'engine segna le porte arrivate dall'uscita `approved`,
  e il registry rifiuta di eseguire il plugin con un valore su una porta
  non segnata, anche da `POST /api/plugins/execute` o da un agente. Una
  porta senza valore non conta: il plugin gira (per esempio in dry run).
- `Discovery` su un'uscita: la porta porta host trovati dal plugin, non
  quelli che ha ricevuto (sottodomini, host nello scope, CI di un CMDB). A
  fine run l'host li aggiunge alla pagina Asset come `discovered`, da
  confermare, come gli host dei finding. Vale per una stringa o una lista di
  stringhe o di oggetti; da un oggetto si prende il primo fra `host`,
  `hostname`, `fqdn`, `ip`, `address`, `name` e `value` che sia un host. Va
  messa solo sulla porta con l'elenco completo, non su quella di un elemento
  per giro, e mai su una porta con host fuori dallo scope (link esterni di
  un crawl, CDN). Sugli ingressi non ha effetto.

Tipi già in uso:

| Tipo | Contenuto | Prodotto da |
|---|---|---|
| `any` | Qualunque | trasformazioni, `split`, `collect`, `http` |
| `host` | Stringa: IP o hostname | `hello-scan` (ingresso) |
| `portlist` | Lista di numeri di porta | `port-scan`, `nmap-scan`, `hello-scan` |
| `scanresult` | Oggetto: host, porte aperte, dettagli | `port-scan`, `nmap-scan` |
| `reachresult` | Esito di `reach` | `reach` |
| `inventory` | Baseline e inventari | `import-inventory`, `package-inventory`; letto da `baseline-diff` |
| `alert` | Allarme o drift da segnalare | `baseline-diff`, `expect`, `alert` |
| `status` | Esito sintetico | `baseline-diff`, `expect`, `notify` |
| `report` | Testo di riepilogo | `port-report`, `template` |
| `number`, `string` | Valori semplici | vari |
| `findings` | Lista di `Finding` (vedi [03-findings.md](03-findings.md)) | `plugincontract.TypeFindings` |
| `unscoped` | Bersagli non ancora filtrati dallo scope: nomi e IP che una ricerca su Shodan o Censys attribuisce a una query, che possono essere di terzi | `internet-search-discovery`; letto solo da `surface-scope` (ingresso `search`) |

Un tipo specifico protegge da collegamenti senza senso ma lega il plugin a
chi produce quel tipo. Per un ingresso che accetta più forme (una stringa o un
oggetto da cui estrarre un campo) si usa `any` e si valida in `Execute`, come
fanno `port-scan` e `nmap-scan` con `host_path`.

### UI e Render

```go
type ResultUI struct {
    Type    string   `json:"type"`              // table | graph | gallery | severity | text | json
    Columns []string `json:"columns,omitempty"` // solo per table
}
```

`Output.Render` è il payload che la console mostra secondo `UI.Type`. Il
plugin non manda codice nel browser: solo dati.

| `UI.Type` | Forma di `Render` | Note |
|---|---|---|
| `table` | `{"rows": [{"col": valore, ...}, ...]}` | Colonne da `Columns`, oppure dalle chiavi della prima riga. I booleani si vedono come `open`/`closed` |
| `severity` | `{"severity": "high", "title": "...", "text": "..."}` | `severity` obbligatorio, gli altri facoltativi |
| `text` | `{"text": "..."}` | |
| `json` | ignorato | La console mostra `Output.Data` formattato |
| `graph` | `{"nodes": [{"id", "label", "kind"}], "edges": [{"source", "target", "type"}]}` oppure `{"relations": [...]}` | La console disegna il grafo (nodi e archi, con il tipo sull'arco). Con `relations` (lo schema di [03-findings.md](03-findings.md#relazioni)) i nodi si ricavano dalle impronte. Al massimo 500 nodi e 2000 archi: oltre, o senza nodi, la console ripiega sul JSON. `findingkit.RenderGrafo` produce la prima forma da una lista di relazioni |
| `gallery` | `{"rows": [{"url", "error", ...}], "images": [{"url", "final_url", "title", "status", "content_type", "base64"}]}` | Immagini (web-screenshot). La console mostra solo `image/png` e `image/jpeg` con la firma giusta nei primi byte, come `data:` URI, al massimo 50 immagini da 3 MiB; le righe con `error` sotto le immagini. Senza immagini né errori ripiega sul JSON |

Se `Render` non ha la forma attesa (per esempio una tabella senza righe), la
console ripiega sul JSON di `Output.Data`. Il render resta comunque salvato
nell'esito del nodo.

## Input

```go
type Input struct {
    Config    json.RawMessage      `json:"config,omitempty"`
    Data      map[string]any       `json:"data,omitempty"`
    State     json.RawMessage      `json:"state,omitempty"`      // vedi Stato persistente
    AssetMeta map[string]AssetMeta `json:"asset_meta,omitempty"` // vedi Contesto asset_meta
    Proxy     string               `json:"proxy,omitempty"`
    NetScope  *NetScope            `json:"net_scope,omitempty"` // vedi Ambiti autorizzati e netguard
}
```

- `Config` è la config del nodo così come salvata nel workflow, oppure il
  campo `config` di `/api/plugins/execute`. Può essere vuota.
- `Data` contiene un valore per ogni porta d'ingresso il cui edge ha
  "sparato" (il nodo a monte è stato eseguito e ha messo un valore non nullo
  su quella porta d'uscita). Le porte senza valore sono assenti dalla mappa.
  Se più edge arrivano sulla stessa porta, ne resta uno solo.
- `Proxy` è la URL del proxy netguard di questa esecuzione, solo per i
  plugin con `NetguardProxy`; vuota per gli altri. La scrive l'host, contiene
  una credenziale e non va ripetuta in log, risultati o errori.
- `NetScope` sono gli ambiti autorizzati dell'esecuzione: li scrive solo
  l'host, e li applica l'SDK ([Ambiti autorizzati e
  netguard](#ambiti-autorizzati-e-netguard)). Il plugin non deve farci nulla.

**I tipi dei valori dipendono dal percorso.** Nel runtime subprocess ogni
valore ha fatto un giro per JSON: i numeri sono `float64`, le liste `[]any`,
gli oggetti `map[string]any`. Nel runtime `.so`, se anche il nodo a monte è
un `.so`, arriva il valore Go originale (un `[]int` resta `[]int`). Un plugin
robusto accetta entrambe le forme, o normalizza con un giro per JSON:

```go
func normalize(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	return out, json.Unmarshal(b, &out)
}
```

## Output

```go
type Output struct {
    Data      map[string]any  `json:"data,omitempty"`
    Render    json.RawMessage `json:"render,omitempty"`
    Items     []any           `json:"items,omitempty"`
    ItemsPort string          `json:"items_port,omitempty"`
    State     json.RawMessage `json:"state,omitempty"` // vedi Stato persistente
}
```

- `Data`: un valore per porta d'uscita. Una porta assente o con valore `nil`
  **non attiva** i nodi collegati: è così che `filter` blocca un ramo e
  `baseline-diff` emette `drift` solo quando c'è. Chiavi non dichiarate fra
  le uscite non sono collegabili, ma finiscono comunque nell'esito salvato.
  I valori devono essere serializzabili in JSON.
- `Render`: vedi sopra.
- `Items`, `ItemsPort`: chiedono all'engine di iterare, vedi sotto.
- `State`: il nuovo stato persistente del nodo, vedi
  [Stato persistente](#stato-persistente).

Un nodo si attiva se non ha edge in ingresso (sorgente) o se almeno uno dei
suoi edge in ingresso ha sparato. Altrimenti risulta `SKIPPED`.

## Iterazioni: Items, ItemsPort e Collects

Un plugin che ritorna `Items` chiede all'engine di eseguire il sottografo a
valle **una volta per elemento**. È quello che fanno `csv` (una riga alla
volta) e `split` (un elemento di una lista alla volta). Un nodo con
`Manifest.Collects` chiude il ciclo: non gira a ogni elemento ma una volta
sola alla fine, e su ogni porta riceve la lista dei valori arrivati nei giri.

```mermaid
flowchart LR
    csv["csv<br/>Items: 3 righe"] -- out --> scan["port-scan<br/>gira 3 volte"]
    scan -- result --> coll["collect<br/>Collects: gira 1 volta"]
    coll -- out --> rep["report<br/>gira 1 volta"]
    att["constant<br/>attesi"] -- out --> rep
```

Ordine dei risultati per tre righe (i giri possono girare in parallelo, vedi
[Esecuzione parallela](#esecuzione-parallela), ma risultati e liste del
collettore restano in quest'ordine):

```
csv            ── Items = [r0, r1, r2], ItemsPort = "out"
  giro 0       port-scan(in = r0)        iteration "0"
  giro 1       port-scan(in = r1)        iteration "1"
  giro 2       port-scan(in = r2)        iteration "2"
collect        in = [result0, result1, result2]   (una volta, a giri finiti)
report         quando collect e constant hanno finito
```

Regole, da `services/flow/engine.go`:

- Il sottografo iterato sono i nodi raggiungibili dall'iteratore, fino ai
  nodi `Collects` esclusi. Ciò che sta oltre un collettore non fa parte del
  ciclo e gira una volta sola, nell'ordine normale: può quindi ricevere
  anche dati da fuori dal ciclo (il caso tipico è un confronto fra i
  risultati raccolti e una tabella di attesi).
- Ogni elemento arriva sulla porta `ItemsPort`. Se è vuota l'engine usa la
  porta `out`. (Il commento in `contract.go` dice "la prima porta di uscita
  dichiarata": il codice fa altro, quindi indicare sempre `ItemsPort`.)
- Durante il ciclo, per i nodi a valle l'iteratore espone **solo**
  `ItemsPort` con l'elemento corrente: le altre chiavi di `Data` (per
  esempio il `conteggio` di `split`) non arrivano ai nodi del ciclo. Restano
  visibili ai nodi oltre il collettore e nell'esito salvato.
- Ogni giro parte dallo stato accumulato fino all'iteratore, con una copia
  propria: ciò che succede nel giro 1 non si vede nel giro 2.
- Se un nodo del ciclo riceve dati anche da un ramo che non passa
  dall'iteratore (il `constant` dell'esempio, se fosse collegato a
  `port-scan`), il ciclo parte solo quando quel ramo ha finito: ogni giro lo
  vede.
- Al massimo 1000 elementi. Oltre, il run è `FAILED` ma i primi 1000 vengono
  elaborati.
- Un errore in un giro interrompe quel giro, non gli altri. Il run risulta
  comunque `FAILED`.
- Il collettore riceve, per ogni porta d'ingresso, la lista dei valori dei
  giri in cui l'edge ha sparato, **nell'ordine degli elementi** anche quando
  i giri sono finiti in un altro ordine. Una porta che non ha ricevuto nulla arriva
  come lista vuota, e il collettore gira lo stesso: zero risultati è un
  esito.
- Fuori da un ciclo un nodo `Collects` riceve un valore singolo, non una
  lista. Un collettore deve accettare entrambi, come fa `collect`:

  ```go
  lista, ok := grezzo.([]any)
  if !ok {
      lista = []any{grezzo}
  }
  ```

- I cicli si annidano: l'etichetta `iteration` diventa `1.2` (secondo
  elemento del ciclo interno nel giro 1 di quello esterno).

**Lista vuota.** `Items` ha `omitempty`: nel runtime subprocess una lista
vuota non arriva all'host, che vede un nodo senza iterazione. I nodi a valle
di `ItemsPort` non si attivano e il collettore risulta `SKIPPED` invece di
girare con liste vuote. Nel runtime `.so` invece `[]any{}` è un'iterazione
con zero elementi e il collettore gira. Se conta che il collettore giri anche
a zero elementi, va previsto un ramo che lo raggiunga fuori dal ciclo.

Esempio completo, da `plugins/split`:

```go
return plugincontract.Output{
	Items: elementi, ItemsPort: "out",
	Data:   map[string]any{"conteggio": len(elementi)},
	Render: render,
}, nil
```

## Errori

- `Execute` ritorna un errore quando non ha potuto fare il suo lavoro:
  config non valida, input mancante, bersaglio irraggiungibile se è questo
  che rende il controllo impossibile, `ctx` annullato. Il nodo risulta
  `FAILED` con quel messaggio, preceduto dall'host da
  `errore nel plugin "<nome>": `.
- Un esito negativo **non** è un errore: una porta chiusa, un certificato
  scaduto, un header mancante sono dati (e spesso finding).
- Fuori da un ciclo un errore ferma il run: nessun altro nodo parte. Con
  l'esecuzione parallela i nodi già in corso su altri rami arrivano in fondo
  e il loro esito viene registrato, ma i cicli in corso non avviano altri
  giri. Dentro un ciclo un errore ferma solo quel giro; in un collettore,
  solo i collettori di quel ciclo.
- Un panic viene recuperato e diventa un errore (`panic nel plugin: ...`) in
  entrambi i runtime; il processo subprocess resta vivo.
- Il messaggio di errore finisce nello storico dei run e nella risposta
  dell'API: niente segreti, niente URL complete (vedi
  [08-best-practices.md](08-best-practices.md)).

## Esecuzione parallela

L'engine esegue insieme i nodi indipendenti: un nodo parte appena tutti i
nodi a monte hanno finito, al massimo `FLOW_MAX_PARALLEL` chiamate per run
(default 4; `1` = un nodo alla volta, nell'ordine topologico). Anche i giri
di un ciclo girano in parallelo, con lo stesso limite. Non cambia nulla di
ciò che un nodo riceve: gli ingressi sono gli stessi di un'esecuzione
sequenziale, e risultati, liste dei collettori ed errore del run sono
sempre nello stesso ordine, qualunque nodo finisca prima.

Per chi scrive un plugin:

- **subprocess**: un processo per plugin, una chiamata alla volta. Due nodi
  (o due giri) con lo stesso plugin si mettono in coda: l'engine fa la coda
  *prima* di far partire il timeout del nodo, quindi l'attesa non consuma
  `FLOW_NODE_TIMEOUT`. Non serve fare nulla, ma un plugin lento rallenta
  tutti i nodi che lo usano. Due istanze installate (nomi diversi) girano
  invece insieme;
- **`.so`**: `Execute` può essere chiamata da più goroutine **nello stesso
  momento**, anche dallo stesso nodo in giri diversi. Deve essere sicura per
  l'uso concorrente: niente stato globale modificato senza lock, niente cache
  condivise non protette. `go test -race` sul plugin è il minimo;
- un plugin con effetti fuori dal flow (una notifica, un file scritto) non
  deve dare per scontato l'ordine rispetto ai nodi di altri rami: è garantito
  solo rispetto ai nodi a monte.

## Ripresa di un run

`POST /api/runs/:runId/resume` riprende un run fallito (anche interrotto da
un riavvio del server): i nodi riusciti **non vengono rieseguiti**, il loro
output viene riletto dall'esito salvato e passato a valle; ripartono solo i
nodi falliti, quelli mai arrivati e ciò che sta a valle. Un ciclo si riusa
solo se era completo, altrimenti ripartono tutti i suoi giri. Per un plugin:

- l'output riusato ha fatto un giro per JSON (come sempre nel runtime
  subprocess): un `.so` a valle riceve `float64`, `[]any` e `map[string]any`
  anche se il nodo a monte era un `.so`. È un motivo in più per accettare
  entrambe le forme (vedi [Input](#input));
- un output che non si serializza in JSON non si può riusare: alla ripresa
  il nodo viene rieseguito;
- un nodo riusato non gira: un `notify` già partito non riparte. I suoi
  finding contano come visti ma non ne risolvono nessuno (vedi
  [03-findings.md](03-findings.md)).

## Stato persistente

Un plugin che dichiara `State: true` nel manifest ha uno **stato del nodo**
che sopravvive fra un run e l'altro: un cursore (l'ultimo certificato visto
da un monitor), una cache con scadenza, un conteggio di assenze. Senza, un
plugin non ha dove tenerlo: `/tmp` è condiviso fra i plugin e non fidato, e
il processo può essere riavviato in qualunque momento.

```go
func (p monitor) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var st struct {
		Ultimo int64 `json:"ultimo"`
	}
	if len(in.State) > 0 {
		if err := json.Unmarshal(in.State, &st); err != nil {
			st.Ultimo = 0 // stato di una versione vecchia: si riparte
		}
	}
	nuovi, ultimo, err := leggiDopo(ctx, st.Ultimo)
	if err != nil {
		return plugincontract.Output{}, err // lo stato resta com'era
	}
	st.Ultimo = ultimo
	b, _ := json.Marshal(st)
	return plugincontract.Output{Data: map[string]any{"new": nuovi}, State: b}, nil
}
```

Le regole:

- **Uno stato per nodo di un workflow.** Lo scrive solo l'host, nella
  tabella `plugin_state`. Un plugin non vede lo stato di altri nodi, nemmeno
  di un altro nodo con lo stesso plugin nello stesso workflow. Un nodo che
  cambia plugin diventa un nodo nuovo e riparte senza stato; cancellare il
  nodo o il workflow cancella anche lo stato.
- **In ingresso** `Input.State` è il JSON che il plugin ha restituito
  l'ultima volta che il nodo è **riuscito**. È vuoto alla prima esecuzione,
  dopo un azzeramento, fuori da un workflow (`POST /api/plugins/execute`) e
  per i plugin che non dichiarano `State`.
- **In uscita** `Output.State` vuoto lascia lo stato com'era; un valore JSON
  qualunque (di solito un oggetto) lo sostituisce; il letterale `null` lo
  cancella. L'host lo salva solo se il nodo riesce: un errore lascia lo stato
  di prima. Lo toglie anche dall'esito del run: non compare nello storico né
  arriva ai nodi a valle.
- **Al massimo `plugincontract.MaxStateBytes` (256 KiB)** serializzato, e JSON
  valido. Oltre, il nodo **fallisce** e lo stato non viene salvato: uno stato
  troncato in silenzio sarebbe peggio di nessuno stato.
- **Dentro un ciclo è in sola lettura**: ogni giro riceve lo stesso
  `Input.State`, ma restituire `Output.State` fa fallire il giro, perché i
  giri girano in parallelo e non c'è un "ultimo" da tenere. Un cursore si
  aggiorna in un nodo fuori dal ciclo, dopo `collect`.
- **Ripresa di un run**: un nodo riusato non gira e non riscrive lo stato.
- **Due run dello stesso workflow insieme** leggono lo stesso stato e vince
  l'ultimo che scrive. Un plugin che non tollera la ripetizione (un cursore
  che deve avanzare una volta sola) deve sopportare di rivedere qualcosa due
  volte: lo stato è un'ottimizzazione, i finding restano idempotenti per
  impronta.
- **Niente segreti**: lo stato finisce nel database e nei backup in chiaro.
  Per le chiavi ci sono le variabili d'ambiente.
- **Versionalo**: un plugin aggiornato riceve lo stato scritto dalla versione
  precedente. Un campo `v` o una decodifica tollerante evitano un nodo che
  fallisce per sempre.

Con `GET /api/workflows/{id}/state` si vedono i nodi con uno stato (dimensione, ultimo run che l'ha scritto, ma non il contenuto, che
è del plugin); `DELETE /api/workflows/{id}/state/{nodeId}` lo azzera e alla
prossima esecuzione il plugin riparte come la prima volta.

Il campo è facoltativo e retrocompatibile: un plugin vecchio non lo dichiara
e non vede nulla di diverso, un plugin nuovo su un host vecchio riceve sempre
`Input.State` vuoto (e il suo `Output.State` viene ignorato). Il protocollo è
lo stesso in tutti i runtime, perché `State` viaggia dentro `Input` e
`Output` come gli altri campi.

## Contesto asset_meta

Un plugin che mette `plugincontract.ContextAssetMeta` (`"asset_meta"`) in
`Manifest.Context` riceve in `Input.AssetMeta` i metadati che l'operatore ha
dato agli host nella pagina **Asset** (o che
[asset-meta-sync](../plugins/asset-meta-sync.md) ha scritto da una CMDB):

```go
type AssetMeta struct {
    Owner       string   `json:"owner,omitempty"`
    Tags        []string `json:"tags,omitempty"`
    Criticality string   `json:"criticality,omitempty"` // low, medium, high, critical o vuota
}
```

- La chiave è l'host come lo calcola `plugincontract.HostOf`, la stessa
  funzione con cui l'host raggruppa i finding: `https://web.example.com:8443/x`,
  `web.example.com:8443` e `WEB.example.com.` sono tutti `web.example.com`.
  Per cercare un asset usare `in.MetaOf(asset)`, che applica `HostOf`.
- Ci sono **solo gli host che compaiono negli ingressi del nodo** (i campi
  `asset`, `host`, `ip`, `target` e `hostname` degli oggetti e le stringhe
  nelle liste, fino a sei livelli) e che hanno metadati, al massimo
  `plugincontract.MaxAssetMetaHosts` (5000). Un plugin non può elencare
  tutta la pagina Asset.
- È in **sola lettura** e solo dentro un workflow: fuori
  (`POST /api/plugins/execute`) la mappa è vuota. Per scrivere i metadati
  c'è il nodo integrato `asset-meta-sync@builtin`.
- Un host che non ha metadati semplicemente non c'è: il plugin deve
  funzionare anche con la mappa vuota, usando la config come ripiego.

[risk-score](../plugins/risk-score.md) lo usa per la criticità degli host
che la config non copre:

```go
if m, ok := in.MetaOf(f.Asset); ok && m.Criticality != "" {
	peso = pesi[m.Criticality]
}
```

Un valore di `Context` che l'host non conosce viene tolto al caricamento:
un plugin scritto per un host più nuovo gira lo stesso, senza quel contesto.

## Effetti

`Manifest.Effects` dichiara cosa fa il plugin fuori dal suo processo.
L'host lo usa per decidere chi può lanciare il nodo e, con la policy
([DESIGN-POLICY.md](../DESIGN-POLICY.md)), con quali bersagli. È una
**dichiarazione**, non un permesso: un plugin che fa più di quanto dichiara
lo fermano netguard e il sandbox, non questo campo. Si scrive con le
costanti di `plugincontract`:

```go
Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
```

| Costante | Valore | Quando dichiararlo |
|---|---|---|
| `EffectNetPublic` | `net:public` | Si collega a servizi pubblici (API come NVD, GitHub, Shodan, feed) o a host scelti dalla config che possono essere pubblici |
| `EffectNetPrivate` | `net:private` | Può collegarsi a host di reti private o interne. Lo dichiara **ogni** plugin che si collega a host, URL o IP scelti dalla config o dagli ingressi (anche se oggi lo si usa su host pubblici), e chi parla con sistemi interni: Jira on-prem, LDAP, WinRM, API di Kubernetes, registry, SIEM, DefectDojo con `base_url` configurabile. Un plugin che parla solo con API pubbliche a host fisso non lo dichiara |
| `EffectIntrusive` | `intrusive` | Può disturbare il bersaglio o lasciare tracce oltre a una normale richiesta: scansione di porte, forza bruta di percorsi, nuclei o ZAP attivi, tentativi di login, enumerazione aggressiva, molte richieste. Non lo sono leggere un certificato, una pagina, gli header, un record DNS, un banner con una connessione, né un login con le credenziali date dall'operatore seguito da sole letture (inventari autenticati, bind LDAP). Conta quello che il plugin *può* fare: un'opzione spenta per default che disturba il bersaglio basta a dichiararlo |
| `EffectReadsAllData` | `reads:all-data` | Legge i dati di altri workflow dal database dell'host (finding, run, inventario, asset, relazioni). Solo i nodi integrati possono farlo davvero |
| `EffectWritesExternal` | `writes:external` | Crea o modifica qualcosa fuori da checkmate: ticket, issue, pull request, notifiche (email, Slack, webhook), invii a SIEM, DefectDojo, piattaforme CTI |
| `EffectSecrets` | `secrets` | Legge segreti, dai campi `*_env` della config o da variabili d'ambiente fisse (chiavi API dei provider, token) |
| `EffectNone` | `none` | Nessun effetto esterno: trasformazioni pure, nodi locali. Non si combina con gli altri |

Regole:

- **Senza `Effects`** il plugin si tratta in modo prudente, come
  `net:public` + `net:private` + `intrusive`
  (`Manifest.HasEffect`): un plugin di terzi non ottiene meno controlli solo
  perché non dichiara nulla. Il default non dà mai `reads:all-data`,
  `writes:external` né `secrets`.
- Al caricamento il registry toglie i valori che non conosce e i doppioni,
  tenendo l'ordine; `none` insieme ad altri effetti si scarta e restano gli
  altri. Un elenco di soli valori sconosciuti diventa vuoto, cioè prudente.
- I plugin che dichiarano `reads:all-data` sono i nodi che leggono i dati di
  tutti i team (`accesso.NodiDiTutti`): chi lavora per team non li lancia e
  non vede i run dei workflow comuni che li contengono.
- I plugin inclusi devono dichiarare gli effetti: lo controlla
  `go test ./plugins/manifestcheck -run TestEffettiDeiPluginInclusi`.
  `cmd/plugin-new` genera un manifest con `net:public` e `net:private`, da
  adattare.

## Ambiti autorizzati e netguard

Con il controllo dei bersagli di un team in `registra` o `applica`
([DESIGN-POLICY.md](../DESIGN-POLICY.md) §6, passi 6 e 6b), l'host passa a
ogni esecuzione di un plugin `net:private` gli ambiti del team in
`Input.NetScope`:

```go
type NetScope struct {
    Mode    string   `json:"mode"`    // "applica" o "registra"; un altro valore vale "applica"
    Targets []string `json:"targets"` // nomi, *.dominio, IP, reti CIDR, già normalizzati
}
```

`serve.Serve` li dà a `plugins/netguard` per la durata di `Execute`
(`netguard.UsaAmbito`) e lo dice all'host nell'handshake
(`Handshake.NetScope`). Da quel momento ogni connessione aperta con
`netguard.Dialer`, `Transport` o `Client`, redirect compresi, e ogni
connessione che passa dal proxy netguard dell'esecuzione, verso un host
fuori dagli ambiti:

- in `applica` si rifiuta, con un errore che avvolge `netguard.ErrBloccato`:
  `connessione a X rifiutata: fuori dagli ambiti autorizzati`, scritto anche
  su stderr (nel log dell'host) una volta per host;
- in `registra` parte, e su stderr resta `solo registra: connessione a X
  fuori dagli ambiti autorizzati, lasciata passare`.

Il confronto è quello della policy: un nome si confronta come nome prima
della risoluzione (esatto, o `*.dominio`, che non comprende il dominio
stesso), un IP letterale con gli indirizzi e le reti dell'ambito (un
IPv4-mapped come IPv4). Un nome autorizzato che si risolve in un indirizzo
vietato resta vietato (metadata, link-local, `NETGUARD_BLOCK_PRIVATE`); uno
che si risolve in un indirizzo non pubblico (privato, loopback, CGNAT, ULA)
passa solo se l'IP sta anche in una voce IP o rete dell'ambito
(`… risolve verso un indirizzo privato fuori dagli ambiti: aggiungi l'IP o
la rete`).
Nessun host è sempre ammesso, tranne i resolver di `/etc/resolv.conf` sulla
porta 53: le API fisse del plugin (NVD, GitHub, il feed di un vendor, un
resolver scelto nella config, i nameserver autoritativi di una zona) vanno
negli ambiti del team. La modalità `registra` serve a scoprirle prima di
passare ad `applica`.

Cosa deve fare chi scrive un plugin:

- usare **sempre** netguard per le connessioni: `netguard.Client`,
  `netguard.Transport`, `netguard.Dialer(...).DialContext` o
  `DialTLSContext`. `Dialer(...).Net()` dà il `net.Dialer` per le librerie
  che lo vogliono (il client DNS): lì il nome non si confronta, e con un
  ambito si confronta solo l'IP risolto;
- se risolve un nome da sé e si collega all'IP (per fissare l'indirizzo
  controllato, o per mandare Host e SNI del nome a un IP preciso), aprire la
  connessione con `netguard.PerNome(ctx, nome, ips...)`, passando gli IP
  risolti: uno di quegli IP vale come il nome (se non pubblico, con la voce
  IP o rete), ogni altro IP si confronta per quello che è;
- se fa rete anche fuori da netguard (socket raw, un binario che non passa
  dal proxy), dichiarare `RawNetwork`;
- girare come subprocess con `serve.Serve`: un `.so` gira nel processo
  dell'host e non riceve gli ambiti (`ApplicaAmbiti` è falso), come un
  subprocess che non usa l'SDK. Con un team in `applica` la policy li nega
  (regola `bersagli:fuori-da-netguard`) e il registry non li esegue.

## Versione del contratto

`plugincontract.APIVersion` vale oggi `1`. L'host rifiuta un plugin con
un'altra versione, sia nell'handshake sia nel manifest. Cambia solo con
modifiche incompatibili del contratto o del protocollo: aggiungere un campo
facoltativo al manifest non la cambia, perché i plugin vecchi lo omettono e
JSON lo ignora. Vedi [07-packaging.md](07-packaging.md#versioni-e-compatibilità).
