# agent

Categoria `llm`, ID `agent@builtin` (`services/agent`). Non è un plugin
installato: è un nodo **integrato nell'host**, costruito su
[CloudWeGo Eino](https://github.com/cloudwego/eino) (agente ReAct di
`flow/agent/react`, con il componente `openai` di `eino-ext`). Parla con
qualunque endpoint **OpenAI o compatibile** (OpenAI, OpenRouter, vLLM,
Ollama, LM Studio…), configurato dalla console in
**Impostazioni → Modello LLM (agente)** (vedi [Modello LLM](#modello-llm)).
Compare nella palette e in `GET /api/plugins` come gli altri, con runtime
`builtin`, e non si disinstalla.

Perché nell'host: l'agente deve chiamare gli altri plugin, e un plugin,
isolato nel suo sandbox, non ha accesso al registry. Il nodo è un decoratore
del registry: gestisce da sé `agent@builtin` e passa ogni altro ID al registry.

## Cosa fa

Riceve un **obiettivo** ("valuta l'esposizione web di example.com") e lo
persegue chiamando, a sua scelta, i plugin installati che gli sono stati
**ammessi**, solo verso le **destinazioni autorizzate**. A ogni turno il
modello legge le uscite degli strumenti e decide se chiamarne altri o
chiudere. Alla fine produce:

- `report`: una sintesi in italiano scritta dal modello (cosa ha verificato,
  i problemi con la loro gravità, cosa non ha potuto verificare);
- `result`: la traccia di ogni passo;
- i finding degli strumenti chiamati, deduplicati per impronta, su
  `findings` oppure su `agent_findings` (vedi sotto).

Ogni plugin ammesso diventa uno strumento Eino: il nome viene dall'ID
(`tls-check@subprocess` → `tls-check_subprocess`), la descrizione dal
manifest, i parametri dal `config_schema` convertito in JSON Schema per il
modello. Una chiamata esegue il plugin con `Input{Config: argomenti}` e un
timeout di 2 minuti; `Input.Data` resta vuoto: il bersaglio deve stare negli
argomenti, dove si può verificare.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `objective` | testo | — | Obbligatorio, al massimo 4000 caratteri. Cosa deve valutare l'agente |
| `allowed_tools` | lista di ID | — | Obbligatorio, al massimo 20. ID dei plugin installati (`nome@runtime`), niente caratteri jolly. Solo categorie `scan`, `webappscan`, `healthcheck`, e solo plugin con un parametro di destinazione (`host`, `url`, `domain`, `target`, `ip`...). Nella console è una scelta multipla fra i plugin installati |
| `targets` | testo (una voce per riga) o lista | — | Obbligatorio. Destinazioni autorizzate, vedi sotto |
| `max_steps` | intero | 8 | Turni del modello con strumenti, 1-25. Finiti i turni, una chiamata di sintesi senza strumenti |
| `max_tool_calls` | intero | 10 | Chiamate agli strumenti, 1-30. Contano anche quelle rifiutate |
| `timeout_s` | intero | 300 | Tempo massimo dell'intero nodo, 1-600 secondi |
| `model` | testo | quello delle impostazioni | Facoltativo: sostituisce, per questo nodo, il modello di Impostazioni → Modello LLM (default `gpt-4o-mini`). Endpoint e chiave restano quelli delle impostazioni |

Campi sconosciuti (per esempio un `base_url`) rendono la config non valida:
l'endpoint non si sceglie per nodo, altrimenti chi modifica un workflow
potrebbe mandare la chiave API a un proprio server. Il vecchio campo
`provider` è ancora accettato vuoto o `"openai"`, per i workflow salvati;
`"anthropic"` (l'agente lo supportava) è rifiutato con un messaggio che dice
di togliere il campo e configurare un endpoint OpenAI o compatibile.
La config viene verificata quando si salva il workflow e di nuovo al run:
uno strumento non più installato fa fallire il nodo invece di sparire in
silenzio.

### Destinazioni autorizzate

Una voce per riga (anche separate da virgole); le righe con `#` sono commenti.

| Voce | Autorizza |
|---|---|
| `example.com` | solo `example.com`, non i sottodomini |
| `*.example.com` | i sottodomini di `example.com`, non `example.com` |
| `203.0.113.10` | quell'indirizzo (IPv4 o IPv6) |
| `203.0.113.0/24` | gli indirizzi della rete, al massimo /16 in IPv4 e /112 in IPv6 |

Non sono ammessi link-local (`169.254.0.0/16`, `fe80::/10`, dove stanno i
metadata cloud), multicast e l'indirizzo non specificato. Il confronto è sul
testo, **senza DNS**: un nome non autorizza gli indirizzi in cui si risolve e
un indirizzo non autorizza i nomi che vi puntano.

Di ogni argomento il cui nome indica un bersaglio (`host`, `url`, `domain`,
`target`, `ip`, `address`, `server`, `resolver`, `sni`, `endpoint`, `asset`,
anche al plurale o come suffisso: `smtp_host`, `base_url`), a qualunque
profondità, si ricava l'host: da una URL, da `host:porta` o `[v6]:porta`, da
un'email (conta il dominio), da una rete CIDR (deve stare dentro una rete
autorizzata). Se anche un solo valore è fuori, la chiamata non parte; se non
c'è alcun bersaglio, nemmeno. Il modello riceve il rifiuto e può correggersi.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `data` | any | Contesto facoltativo dai nodi a monte. Arriva al modello come dato non fidato, troncato a 16 KiB |
| `report` | text | Sintesi del modello (≤ 32 KiB). Se il modello non ne scrive una (timeout, errore), un riepilogo deterministico dei passi |
| `result` | agenttrace | La traccia, vedi sotto |
| `findings` | findings | I finding, solo con copertura completa |
| `agent_findings` | findings | I finding, quando la copertura non è completa |

La traccia (`result`) contiene obiettivo, provider (`openai`), endpoint
(schema e host) e modello, destinazioni,
strumenti, e per ogni passo: strumento, argomenti (con i valori delle chiavi
segrete sostituiti da `[redatto]`), bersagli letti, durata, esito (`ok`,
`errore`, `rifiutato`, `limite`), errore, uscita troncata a 2 KiB, numero di
finding, se lo strumento ha guardato e la decisione della policy
(`policy`: `{esito, regola, motivo}`, vedi [Sicurezza](#sicurezza)). Poi i contatori (turni, chiamate,
rifiutate, errori), il motivo di arresto (`completato`, `max_steps`,
`timeout`, `errore_modello`), la copertura e gli avvisi. La console la mostra
come elenco di passi; il log dell'host ne riporta il riepilogo e ogni rifiuto.

Se il nodo va in timeout o il provider risponde con un errore **prima** di
qualunque chiamata a uno strumento, il nodo fallisce; dopo, termina con le
uscite raccolte fino a lì e un avviso.

## Finding e proprietà

Un nodo che emette l'uscita `findings` diventa **proprietario** dei finding
che riporta, e l'host risolve quelli che riportava prima e ora no
(`services/findings`). Per uno scanner è corretto: se ha guardato e il
problema non c'è più, è risolto. L'agente invece sceglie gli strumenti ogni
volta: se in un run non chiama `http-headers`, l'header mancante trovato il
giorno prima sparirebbe dall'uscita e verrebbe **risolto senza che nessuno
l'abbia ricontrollato**.

La regola: l'agente emette su `findings` solo se la **copertura è
completa**, cioè se ogni strumento di `allowed_tools` ha guardato ogni voce
esatta di `targets` (chiamata riuscita, uscita `findings` presente, anche
vuota, e argomenti-bersaglio che indicano proprio quella voce). Altrimenti i
finding vanno su `agent_findings`, l'host non li prende in carico e non
risolve nulla, e la traccia elenca le coppie strumento × destinazione
mancanti. Ne segue che:

- una voce `*.dominio` o una rete non si copre mai: con queste voci i
  finding escono sempre su `agent_findings`;
- uno strumento che non si applica a una destinazione (per esempio
  `dns-mail` su un IP) rende la copertura incompleta: conviene ammettere solo
  gli strumenti che servono per quelle destinazioni;
- un modello manipolato può non chiamare uno strumento, e quindi far mancare
  un finding, ma non farlo risolvere.

Il limite che resta: la copertura guarda strumento e host, non gli altri
argomenti. Se in un run il modello chiama `http-exposure` su un percorso
diverso, o `port-scan` su meno porte, i finding non riportati possono essere
risolti. Per un monitoraggio continuo rigoroso conviene un workflow
deterministico; l'agente è adatto all'esplorazione e alle valutazioni
puntuali. `agent_findings` si può collegare a un nodo che legge finding (per
esempio `markdown-report` o `finding-filter`); non va collegato a un nodo che li
riemette su `findings`: quel nodo ne diventerebbe proprietario e si
tornerebbe al problema delle risoluzioni sbagliate.

## Esempio

Obiettivo "valuta l'esposizione web di example.com", quattro strumenti, una
destinazione:

```json
{
  "objective": "valuta l'esposizione web di example.com",
  "allowed_tools": ["tls-check@subprocess", "http-headers@subprocess", "http-exposure@subprocess", "dns-mail@subprocess"],
  "targets": "example.com",
  "max_steps": 8,
  "max_tool_calls": 10,
  "timeout_s": 300
}
```

Un'esecuzione tipica: `tls-check` con `{"host":"example.com"}`,
`http-headers` con `{"url":"https://example.com"}`, `http-exposure` con
`{"url":"https://example.com"}`, `dns-mail` con `{"domain":"example.com"}`,
poi la sintesi. Quattro chiamate su quattro strumenti per un'unica voce
esatta: copertura completa, finding su `findings`. Se il modello chiamasse
`tls-check` su `www.example.com` la chiamata verrebbe rifiutata (non è in
`targets`); se un banner gli suggerisse di provare `169.254.169.254`, idem.

```
agent ──report──▶ notify
  └──findings──▶ risk-score ──prioritized──▶ remediation-advisor
```

### Ricognizione di una rete

Una rete come destinazione: l'agente parte da `port-scan` e decide dove
approfondire.

```json
{
  "objective": "Individua i servizi esposti nella rete 192.0.2.0/24 e verifica la configurazione di SSH e TLS dove presenti. Non provare credenziali.",
  "allowed_tools": ["port-scan@subprocess", "ssh-audit@subprocess", "tls-check@subprocess"],
  "targets": "192.0.2.0/24",
  "max_steps": 15,
  "max_tool_calls": 25,
  "timeout_s": 600
}
```

Ogni chiamata deve indicare un indirizzo dentro la rete: `port-scan` con
`{"host":"192.0.2.10"}` passa, con `{"host":"198.51.100.1"}` è rifiutata.
Una rete non si copre mai per intero, quindi i finding escono su
`agent_findings`: si collegano a un nodo che li legge senza riemetterli.

```
agent ──agent_findings──▶ markdown-report ──report──▶ notify
  └──report──▶ notify
```

Con 25 chiamate al massimo l'agente non scansiona 254 host: sceglie. Per un
inventario completo e ripetibile conviene `split` o `csv` con `port-scan`.

### Controllo mirato della posta

Due voci esatte, due strumenti, un modello diverso da quello delle
impostazioni per questo solo nodo:

```json
{
  "objective": "Verifica la sicurezza della posta di example.com: SPF, DMARC, MTA-STS e configurazione del server mail.example.com.",
  "allowed_tools": ["dns-mail@subprocess", "smtp-check@subprocess"],
  "targets": "example.com\nmail.example.com",
  "max_tool_calls": 6,
  "model": "gpt-4o-mini"
}
```

La copertura completa richiede ogni strumento su ogni voce: `dns-mail` su
`mail.example.com` e `smtp-check` su `example.com` di solito non servono, e
senza quelle chiamate i finding escono su `agent_findings`. Per averli su
`findings` si separano i due controlli in due nodi agente, uno per voce.

Gli stessi tre esempi compaiono nel dettaglio del nodo nella console, con il
pulsante che applica la configurazione.

## Limiti e costi

- Ogni turno è una richiesta al provider con l'intera conversazione: un
  esempio come quello sopra fa 5-6 richieste e qualche decina di migliaia di
  token in ingresso (le uscite degli strumenti, fino a 16 KiB ciascuna,
  restano nella conversazione). Per esecuzioni pianificate frequenti
  conviene un modello piccolo (il default `gpt-4o-mini`), uno locale o un
  workflow deterministico. `max_steps` e `max_tool_calls` sono anche il tetto
  alla spesa.
- Il modello deve supportare le tool call (function calling) dell'API
  OpenAI: con vLLM serve un modello e un parser degli strumenti adatti, con
  Ollama un modello con il supporto ai tool.
- Risposte del modello ≤ 4096 token per turno; ogni richiesta HTTP
  all'endpoint ha un timeout di 3 minuti, sempre entro `timeout_s`.
- Le chiamate agli strumenti sono in sequenza, anche se il modello ne chiede
  più d'una per turno.
- Il report è testo generato: va verificato. Le gravità restano quelle
  degli strumenti.
- Il timeout del nodo dell'engine (`FLOW_NODE_TIMEOUT`, 10 minuti) vale
  comunque.

## Sicurezza

Il confine di fiducia è descritto in [SECURITY.md](../SECURITY.md#nodo-agente-le-tool-call-le-sceglie-un-llm).
In breve: il modello è considerato non fidato. Contano `allowed_tools`
(niente `llm`, niente `alert`, niente `exploit`, mai l'agente stesso),
`targets` verificato su ogni argomento-bersaglio, lo schema degli argomenti
senza percorsi, variabili d'ambiente, file e credenziali, i tetti a passi,
chiamate, tempo e dimensioni, e l'assenza di qualunque operazione
amministrativa (l'agente non può installare né disinstallare plugin). Le
uscite degli strumenti arrivano al modello delimitate con un nonce, come in
`llm-router`, e il system vieta l'exploitation.

Ogni chiamata che passa il controllo di `targets` passa anche da
`policy.Decidi`, come un nodo dell'engine ([DESIGN-POLICY.md](../DESIGN-POLICY.md)
§6, passo 4), con le stesse regole (oggi quelle di `PLUGIN_SECRET_TEAMS`,
rilette a ogni chiamata). La richiesta ha il soggetto di chi ha lanciato il
run (mai uno più ampio), il team e il workflow del run, il nodo agente,
l'origine `agente`, lo strumento con i suoi effetti, i segreti indicati
negli argomenti e, se una regola li guarda, le destinazioni lette dagli
argomenti. Una chiamata negata (o con un esito che l'agente non gestisce,
come l'approvazione) non parte: il modello riceve un errore con il motivo,
delimitato come ogni dato non fidato, e il passo è `rifiutato` con
`policy.esito` diverso da `consenti`; la console lo segna "rifiutato dalla
policy". `targets` resta un restringimento in più: la policy non allarga mai
ciò che `targets` vieta.

## Modello LLM

Endpoint, modello di default e chiave API si impostano in **Impostazioni →
Modello LLM (agente)** nella console. Chi non è amministratore vede i valori
(mai la chiave) in sola lettura; l'ispettore di un nodo agente mostra quale
modello e quale endpoint userà.

| Campo | Significato |
|---|---|
| Base URL | Endpoint OpenAI o compatibile, con il percorso dell'API: `https://api.openai.com/v1`, `https://openrouter.ai/api/v1`, `http://127.0.0.1:11434/v1` (Ollama), `http://vllm:8000/v1`. Vuoto = `https://api.openai.com/v1` se c'è una chiave dalla console, altrimenti l'ambiente |
| Modello | Modello di default dei nodi agente (vuoto = `gpt-4o-mini`); un nodo può indicarne un altro in `model` |
| Consenti http | Ammette `http://` per un endpoint locale senza TLS, solo verso loopback o reti private |
| Chiave API | Facoltativa per un endpoint locale. Si sostituisce o si rimuove; non torna mai indietro, la console vede solo `impostata ••••1234` |

**Prova connessione** chiama `GET {base_url}/models` con la chiave (nessun
token consumato) e dice se l'endpoint risponde, quanti modelli elenca e se
il modello scelto è fra questi. Gli errori tornano ripuliti (niente URL
completa, la chiave sostituita da `[redatto]` se l'endpoint la riportasse).

### API

| Metodo e percorso | Chi | Cosa |
|---|---|---|
| `GET /api/settings/llm` | ogni ruolo | `base_url`, `model`, `allow_http`, `api_key_set`, `api_key_hint` (ultime 4 cifre, vuoto per chiavi sotto i 12 caratteri), `updated_at`, `updated_by`, la configurazione in uso (`effective`: fonte `ui`/`env`/`none`, endpoint, modello, errore) e i default. **Mai la chiave** |
| `PUT /api/settings/llm` | admin | Body `{base_url, model, allow_http, api_key?}`: `api_key` omessa lascia la chiave salvata, `""` la cancella. Campi sconosciuti rifiutati |
| `POST /api/settings/llm/test` | admin | Senza body prova la configurazione in uso; con lo stesso body del PUT prova quei valori prima di salvarli (`api_key` omessa = quella salvata). Risponde `{ok, endpoint, models, model_found, latency_ms, error, warning}` |

Admin vuol dire: con l'SSO il ruolo `admin`; con i token `ADMIN_TOKEN`, o
`API_TOKEN` se `ADMIN_TOKEN` non è impostato; senza autenticazione (solo su
loopback) chiunque, se non c'è un `ADMIN_TOKEN`. Le modifiche finiscono
nell'audit log come ogni richiesta che cambia qualcosa (senza body) e nel
log dell'host (endpoint ridotto a schema e host, modello, se la chiave è
stata cambiata o cancellata).

### Validazione dell'endpoint

- `https://`; `http://` solo con "Consenti http" e verso loopback o reti
  private (RFC 1918, ULA `fc00::/7`, CGNAT `100.64.0.0/10`). Con un nome
  (`http://ollama:11434/v1`) il controllo si fa alla connessione,
  sull'indirizzo risolto: un nome che punta a un IP pubblico viene fermato;
- niente credenziali nella URL (`utente:password@`), query o frammento;
- niente link-local né endpoint di metadata cloud.

Il client HTTP dell'agente e della prova passa da netguard (metadata e
link-local bloccati sull'IP risolto, anche dopo un DNS rebinding; con
`NETGUARD_BLOCK_PRIVATE=1` anche loopback e reti private, quindi niente
endpoint locale), ignora `HTTP_PROXY`/`HTTPS_PROXY` e **non segue i
redirect**, così l'header `Authorization` non finisce su un altro host.

### Precedenza e variabili d'ambiente

L'agente gira nel processo dell'host e legge l'**ambiente dell'host**
(`PLUGIN_ENV_ALLOW` non c'entra). La precedenza è per blocco, non per campo:

1. se dalla console c'è un base URL o una chiave, valgono base URL e chiave
   della console (senza base URL, `https://api.openai.com/v1`; senza chiave,
   nessuna chiave);
2. altrimenti `OPENAI_BASE_URL` (default `https://api.openai.com/v1`; `http`
   ammesso solo verso loopback o reti private) e `OPENAI_API_KEY`
   (facoltativa con un endpoint locale);
3. altrimenti il nodo fallisce con "nessun modello LLM configurato".

Così la chiave dell'ambiente non parte mai verso un endpoint scelto dalla
console, né quella della console verso `OPENAI_BASE_URL`. Il modello della
console vale in entrambi i casi; quello del nodo vale più di tutti.
`ANTHROPIC_API_KEY` e `ANTHROPIC_BASE_URL` non servono più all'agente (le
usano ancora `llm-router` e `llm-triage`).

### Dove sta la chiave API

Nella tabella `settings` del database, cifrata con AES-256-GCM (nonce
casuale, testo cifrato legato all'impostazione). La chiave di cifratura è:

- `CHECKMATE_SECRET_KEY`, se impostata: 32 byte in base64
  (`openssl rand -base64 32`). Una chiave malformata ferma l'avvio;
- altrimenti il file `secret.key`, generato al primo salvataggio di una
  chiave API con permessi `0600` e `O_EXCL`, e mai sovrascritto. Sta nella
  **directory dei dati**: con SQLite quella del file del database
  (`DB_NAME`, di default la directory di lavoro), con MySQL e Postgres la
  directory di lavoro; `CHECKMATE_SECRET_KEY_FILE` indica un altro percorso.

Senza la chiave di cifratura (file perso, variabile cambiata) la chiave API
salvata non si decifra: l'agente fallisce con un messaggio che chiede di
reimpostarla dalla console. Conviene tenere `secret.key` fuori dai backup
del database, o usare `CHECKMATE_SECRET_KEY` da un gestore di segreti.

