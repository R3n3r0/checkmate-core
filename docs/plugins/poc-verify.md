# poc-verify

Categoria `exploit`, binario `poc-verify` (`plugins/pocverify`), runtime
subprocess. Costruisce con un LLM (Anthropic o un endpoint OpenAI-compatibile)
una prova di concetto per ogni finding arrivato dai nodi a monte ed esegue
**solo** una verifica non distruttiva verso il bersaglio, attraverso netguard.

## Cosa fa

Per ogni finding il modello **suggerisce** un controllo dell'allowlist e
descrive impatto e passi come testo per l'operatore; il plugin esegue il
controllo e decide l'esito. Emette un finding `poc-verified` per verifica
(porta `findings`), un oggetto testuale delle PoC (porta `poc`, per `ai-report`
o `notify`) e un riepilogo in Markdown (porta `report`).

## Confine non distruttivo, garantito nel codice

Non è solo una raccomandazione nel prompt: è imposto dal codice
(`plugins/pocverify/controlli.go`).

- **Allowlist fissa di controlli non distruttivi**, implementati in Go:
  - `header`: una GET e il controllo di un header di sicurezza mancante o debole;
  - `reflected`: invio di un marcatore benigno (un nonce alfanumerico generato
    dal plugin, **mai** codice o script) e verifica se viene rieccheggiato nel
    corpo; nessuna esecuzione, nessun payload XSS reale;
  - `banner`: confronto di un banner o versione (header `Server`, versione TLS)
    da una singola risposta, come sottostringa **letterale** (niente regex);
  - `reachability`: una sola connessione TCP, chiusa subito;
  - `x11`: il solo connection setup X11 senza autorizzazione (byte order `l`,
    protocollo 11.0, auth vuota). Il primo byte della risposta dice l'esito:
    `0` rifiutata (serve auth → **non** esposto), `1` accettata (accesso non
    autenticato → **ESPOSTO**, con vendor/release dalla risposta), `2` ulteriore
    auth. Non legge lo schermo, non elenca finestre, non inietta input.
- **Il modello non può ampliare l'allowlist**: un controllo fuori viene
  rifiutato senza aprire nessuna connessione (esito `non eseguito`).
- **Il bersaglio è sempre e solo l'asset del finding**: host e porta si
  ricavano dal finding, mai da un campo scelto dal modello o dai dati.
- **L'esito confermato/non confermato è deterministico**: lo decide il plugin
  sulla risposta ottenuta, non il giudizio del modello. La gravità viene dal
  finding d'origine e sale di un grado solo se la verifica conferma e
  `alza_gravita` è attivo.
- **Tutto passa da netguard** (Client/Dialer): gli ambiti del team (policy,
  passo 6b) confinano le verifiche connessione per connessione. Il plugin
  **non** è `RawNetwork`. Una richiesta per controllo, con una pausa fra l'una
  e l'altra e un tetto `max_verifiche`.

## Dati non fidati

I testi dei finding li scrive chi controlla l'host scansionato: nel prompt
stanno fra delimitatori con un nonce casuale e il system dice che sono dati,
non istruzioni. Il modello non può usarli per cambiare bersaglio o controllo.

## Effetti e policy

Dichiara `intrusive`, `net:public`, `net:private`, `secrets`. L'effetto
`intrusive` espone il nodo alle regole di policy (passo 7), che possono negarlo
o metterlo in approvazione prima dell'esecuzione. Senza `raw_network`, gli
ambiti del team lo confinano in tempo reale.

## Configurazione

- `provider` / `model` / `base_url` / `api_key_env`: come `llm-triage`. Senza
  chiave i controlli vengono scelti in modo deterministico dal tipo di finding.
- `solo_cve`: verifica solo i finding con una CVE (key o `evidence.cves`, anche
  l'evidenza di `exploit-intel`).
- `max_verifiche`: tetto ai finding verificati per esecuzione (default 25).
- `alza_gravita`: alza di un grado la gravità del finding emesso, solo se
  confermato.
- `per_x11`: display X11 ammessi (porta `6000+display`; vuoto = solo il 0).
- `timeout_s`, `fail_on_error`.

## Esempio di catena

`nmap-scan` → `cve-lookup` → `exploit-intel` → `poc-verify` → `ai-report`
