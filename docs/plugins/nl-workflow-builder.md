# nl-workflow-builder

Funzione della console, non un nodo: il pulsante **Descrivi** dell'editor dei
workflow e `POST /api/workflows/draft` (`services/nlbuilder`). Traduce una
richiesta in italiano in una **bozza** di workflow (nodi, collegamenti ed
eventuale cron) che la console mostra nell'editor. Non salva e non esegue
nulla.

## Cosa fa

1. Compone il **catalogo** dei plugin installati, nodi integrati compresi:
   ID, categoria, descrizione breve, porte di ingresso e uscita con il tipo
   (e quali ingressi sono obbligatori), campi della config con tipo, valori
   ammessi, default e descrizione, e la config del primo esempio. I plugin
   di categoria `exploit` restano fuori: non si propongono mai, li aggiunge
   a mano chi ne ha l'autorizzazione. Il catalogo resta entro 160 KiB (oltre,
   via gli esempi e le descrizioni si accorciano).
2. Chiede al **modello LLM delle Impostazioni** (lo stesso endpoint OpenAI o
   compatibile del nodo [agent](agent.md)) la bozza in **structured output**,
   con lo schema della risposta e l'**enum degli ID installati** come unici
   `plugin_id` possibili. Se l'endpoint non conosce `json_schema` (400 o
   422) ripiega su JSON mode (`json_object`), poi sul solo prompt.
3. **Valida** la proposta sul server, con le stesse regole del salvataggio
   e qualcuna in più:
   - plugin caricati, config accettata dal plugin (`ValidaConfig`), porte
     esistenti e di tipo compatibile, ingressi obbligatori collegati;
   - chiavi dei nodi uniche e **grafo aciclico** (che il salvataggio lascia
     al run);
   - cron con la sintassi e la distanza minima dei trigger;
   - **bersagli solo espliciti**: ogni host, IP, rete, dominio, URL o
     indirizzo email della config deve comparire nella richiesta (un
     sottodominio di un dominio indicato va bene; i default e i valori
     ammessi dello schema del plugin pure);
   - **segreti solo come nomi**: un campo che porta una chiave, un token,
     una password o un webhook deve essere vuoto, e i campi `*_env` devono
     contenere il nome di una variabile d'ambiente, non un valore. Valori
     con la forma di una chiave nota (`sk-…`, `ghp_…`, `AKIA…`, `xox…`)
     vengono rifiutati ovunque;
   - al massimo 25 nodi e 60 collegamenti, config di un nodo ≤ 16 KiB.
4. Se la bozza non passa, il modello ha **fino a 2 round di riparazione**
   con gli errori del validatore. Dopo, la bozza torna comunque con
   `valid: false` e gli errori, da correggere nell'editor.
5. Dispone i nodi a livelli, da sinistra a destra.

Nell'editor la bozza si guarda (nodi, collegamenti, note del modello,
errori e avvisi) e si **applica al canvas** solo con un clic: sostituisce
il grafo aperto (con conferma, se il canvas non è vuoto), resta da salvare
e il nome del workflow si può cambiare. Il cron proposto non diventa un
trigger: dopo il salvataggio si crea dal pannello Trigger, con l'espressione
già pronta da copiare.

## Configurazione

Non ha una config propria: usa endpoint, chiave e modello di **Impostazioni
→ Modello LLM** (o delle variabili d'ambiente dell'agente). Senza modello
configurato la richiesta risponde 502 con il motivo.

Limiti fissi: descrizione 10–4000 caratteri; 2 bozze in generazione insieme
(oltre, 429); 6 richieste all'endpoint per bozza, ripieghi compresi;
risposta del modello ≤ 6000 token e ≤ 1 MiB; 2 minuti per richiesta, 4 per
la bozza intera.

## Ingressi e uscite

`POST /api/workflows/draft` con `{"prompt": "…"}`. La risposta:

| Campo | Contenuto |
|---|---|
| `name`, `nodes`, `edges` | Nella forma di `POST /api/workflows` (nodi con `key`, `plugin_id`, `config`, `pos_x`, `pos_y`) |
| `cron` | Espressione del trigger proposto, vuota se la richiesta non chiede una pianificazione |
| `notes` | Spiegazione del modello: testo non fidato, la console lo mostra come testo semplice |
| `valid`, `errors`, `warnings` | Esito della validazione e cosa resta da fare (es. creare il trigger, definire le variabili `*_env` sull'host) |
| `rounds` | Proposte del modello: 1 più le riparazioni |
| `model`, `endpoint`, `format` | Modello, endpoint senza credenziali, formato usato (`json_schema`, `json_object`, `testo`) |

Errori: 400 descrizione non valida, 429 troppe bozze insieme, 502 modello non
configurato o endpoint in errore, 504 generazione scaduta.

## Finding

Nessuno: non è un nodo.

## Esempi

> Ogni lunedì alle 8 trova i sottodomini di acme.it, scansiona le porte e
> avvisami su Slack con il webhook in SLACK_WEBHOOK

Bozza: `subdomain-enum(domain: acme.it) → port-scan → notify(channel: slack,
webhook_url_env: SLACK_WEBHOOK)`, cron `0 8 * * 1`.

> Ogni trimestre il pacchetto di evidenze NIS2 al CISO via email

Bozza: `evidence-pack(framework: nis2) → notify(channel: email)`, con un
errore se la richiesta non dice l'indirizzo: il destinatario va scritto, il
modello non lo inventa.

> Scansiona 10.0.0.0/24 con nmap e apri un ticket Jira per i critical

Bozza: `nmap-scan(target: 10.0.0.0/24) → filter → jira-ticket`, con
`api_token_env` da completare se la richiesta non nomina la variabile.

## Limiti

- La qualità della bozza dipende dal modello: con un modello piccolo
  conviene una richiesta breve e concreta (bersaglio, strumenti, canale).
- Il validatore verifica forma e sicurezza, non l'intenzione: una bozza
  valida può non fare quello che si voleva. Va riletta prima di salvarla.
- Le bozze non si conservano: chiudere il dialog le perde.
- Il controllo dei bersagli riconosce IP, reti, URL ed email ovunque, i nomi
  di dominio solo nei campi con un nome da bersaglio (`target`, `hosts`,
  `domain`, `url`, `to`…).

## Sicurezza

- **Non salva e non esegue**: la bozza diventa un workflow solo con il
  normale salvataggio dell'editor, con i permessi di chi lo fa. La richiesta
  è un POST: il ruolo viewer è escluso, come per il salvataggio.
- La richiesta dell'utente arriva al modello fra **delimitatori con un nonce
  casuale**, come dato da tradurre e non come istruzioni; il nonce viene
  tolto dalla richiesta.
- La chiave dell'endpoint viaggia solo nell'header `Authorization`; gli
  errori dell'endpoint sono ripuliti dalla chiave e troncati, e quelli di
  rete ridotti a una parola senza URL né indirizzi. Il client passa da
  netguard (metadata cloud e link-local bloccati), non segue i redirect e,
  con un endpoint `http`, va solo verso loopback o reti private.
- Bersagli e destinatari mai inventati, segreti mai come valori (sopra).
- Le note del modello sono testo non fidato: la console non le interpreta
  come Markdown né HTML.

## Plugin collegati

- [agent](agent.md): lo stesso modello, ma a run time dentro un workflow.
- Le ricette di [ROADMAP-PLUGINS.md](../ROADMAP-PLUGINS.md#5-ricette-end-to-end)
  sono buone richieste da cui partire.
