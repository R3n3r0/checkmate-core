# 8. Buone pratiche

Un plugin riceve input da chi scrive il workflow, da righe di CSV, da
risposte di servizi scansionati: niente di tutto questo è fidato. E gira
dentro uno scanner che ha accesso alla rete interna. Le regole qui sotto
vengono dai plugin inclusi e dai punti emersi nella review di sicurezza
([../SECURITY.md](../SECURITY.md)).

## Validare gli input e mettere tetti

L'host non valida la config contro `ConfigSchema`. Ogni campo va controllato
in `Execute`.

- **Tipi e forma.** Un bersaglio è un IP, un hostname o un CIDR, non una
  stringa qualunque: validarlo con una regex o con `net/netip`. Un valore
  sulla porta d'ingresso può essere di un tipo diverso da quello atteso.
- **Tetti espliciti, con errore.** Un valore fuori scala si rifiuta, non si
  riduce in silenzio: chi ha scritto `concurrency=100000` deve sapere che non
  è quello che ottiene. Da `plugins/portscan`:

  ```go
  func verificaLimiti(cfg config) error {
  	if cfg.Parallelismo > maxParallelismo {
  		return fmt.Errorf("concurrency %d oltre il massimo (%d)", cfg.Parallelismo, maxParallelismo)
  	}
  	if cfg.Ritentativi < 0 || cfg.Ritentativi > maxRitentativi {
  		return fmt.Errorf("retries %d fuori scala (0-%d)", cfg.Ritentativi, maxRitentativi)
  	}
  	if cfg.TimeoutMs > maxTimeoutMs {
  		return fmt.Errorf("timeout_ms %d oltre il massimo (%d)", cfg.TimeoutMs, maxTimeoutMs)
  	}
  	return nil
  }
  ```

- **Tetti su tutto ciò che cresce**: numero di bersagli (`nmap-scan` accetta
  al massimo 65536 indirizzi), numero di porte, parallelismo, ritentativi,
  timeout, byte letti dalla rete (`io.LimitReader`, `http` legge al massimo
  4 MiB), byte letti da un comando esterno (`nmap-scan` legge al massimo
  64 MiB di XML), righe e righe di output. Ricordare i limiti dell'host: 32 MiB
  per risposta, 512 MiB di memoria, 60 s di CPU, 4096 file aperti.
- **Leggere un byte oltre il tetto** per distinguere "esattamente il
  massimo" da "di più", e fallire invece di troncare: un JSON troncato in
  silenzio arriva a valle come dato rotto, o peggio come dato parziale creduto
  completo.
- **Campi sconosciuti** nella config: lo scheletro li rifiuta
  (`DisallowUnknownFields`), così un refuso non passa inosservato.
- **Mettere i limiti anche nello schema** (`maximum`, `enum`) come
  documentazione per chi usa la console, sapendo che nessuno li fa
  rispettare al posto del plugin.

## Niente argomenti liberi agli strumenti esterni

Un plugin che lancia uno strumento (`nmap`, `nikto`, `testssl`) non espone una
casella "argomenti extra". Da `plugins/nmapscan`:

> Nessun argomento arbitrario passa dalla configurazione alla riga di comando:
> le opzioni sono tipizzate e ogni valore che finisce in argv viene validato.
> nmap ha decine di flag che scrivono file, eseguono script NSE e cambiano
> bersaglio; una casella "extra args" nella GUI li renderebbe tutti
> raggiungibili da chi può modificare un workflow.

In pratica:

- ogni opzione dello strumento che serve diventa un campo tipizzato della
  config (`detect_versions: bool` → `-sV`, `timing: int 0-5` → `-T4`);
- ogni valore che finisce in argv passa da una regex che ammette solo la sua
  forma. Un bersaglio non deve mai iniziare con `-`, altrimenti è
  un'opzione: `"-oN /etc/passwd"` arrivato da una riga di CSV;
- `exec.CommandContext(ctx, "nmap", args...)`, mai una shell
  (`sh -c`), mai concatenazioni di stringhe;
- lo stdout e lo stderr dello strumento si catturano con un buffer limitato
  (stdout è il canale del protocollo) e, al superamento, si termina lo
  strumento invece di lasciarlo bloccato sulla pipe;
- lo strumento va in `Requires` e nel rootfs, non si cerca sull'host.

## Errori senza segreti né URL

Il messaggio d'errore finisce nello storico dei run, nella risposta dell'API
e nei log. Non deve contenere:

- **URL complete**: path e query di un webhook contengono spesso il token.
  `netguard.Oscura(url)` la riduce a `schema://host`, `netguard.SenzaURL(err)`
  toglie la URL dagli errori di `net/http`, che la riportano per intero;
- **valori di variabili d'ambiente**, header di autenticazione, password: si
  cita il nome della variabile, non il contenuto;
- **corpi di risposta interi**: al massimo un estratto breve (`http` ne
  riporta 300 caratteri), e solo se non può contenere dati riservati;
- **output grezzo di comandi**: la prima riga di stderr basta a diagnosticare.

Lo stesso vale per stderr (finisce nei log) e per `Render`/`Data` (finiscono
nel database e nelle notifiche a valle). Un errore va formulato per chi
l'ha causato: `host mancante: indicalo in configurazione o collega un nodo a
monte`, non `nil pointer`.

## Idempotenza e determinismo

- `Manifest()` sempre uguale, senza effetti collaterali: viene chiamato a
  ogni avvio e riavvio del processo.
- `Execute` con lo stesso input deve dare lo stesso risultato quando lo stato
  osservato non è cambiato. Ordinare le liste (porte, record, header) prima di
  emetterle: un ordine diverso a ogni run rende inutili i confronti di
  `baseline-diff` ed `expect`.
- Key dei finding stabili ([03-findings.md](03-findings.md)), niente
  timestamp o contatori nell'identità.
- Nessuno stato in memoria fra una chiamata e l'altra: il processo può essere
  stato riavviato, e lo stesso plugin serve nodi di workflow diversi. Niente
  file in `/tmp` del rootfs su cui contare: è condiviso e persiste.
- Un plugin di sola osservazione non modifica il bersaglio. Se deve farlo
  (categoria `exploit`), lo dice nella descrizione e lo fa solo su una
  richiesta esplicita della config.
- Se il controllo non è stato possibile, errore; non una lista di finding
  vuota, che li chiuderebbe tutti.

## Prestazioni

- **Rispettare `ctx`** in ogni operazione bloccante (`DialContext`,
  `NewRequestWithContext`, `CommandContext`) e darsi un timeout proprio dalla
  config, più corto di quello del nodo (10 minuti di default): nel runtime
  subprocess è l'unico modo di rispondere con un errore invece di essere
  uccisi.
- **Parallelismo limitato**: un pool con un tetto (`port-scan` ne usa 64 di
  default, al massimo 1024), mai una goroutine per elemento senza limite.
  Ogni connessione è un descrittore, e il tetto è 4096.
- **Una chiamata alla volta per processo**: due nodi dello stesso plugin
  nello stesso run si aspettano. Un plugin lento rallenta tutti i workflow
  che lo usano. Il parallelismo va dentro la singola `Execute`.
- **CPU cumulativa**: 60 s per la vita del processo. Un'analisi pesante
  (parsing di XML enormi, crittografia in loop) fa uccidere il plugin dopo
  qualche chiamata. Meglio restringere l'input.
- **Output proporzionato**: i dati di ogni nodo restano in memoria fino alla
  fine del run, vengono salvati nel database e passati a valle (al massimo
  1000 iterazioni). Mettere in `Data` ciò che serve ai nodi a valle, non
  ogni byte letto; `Render` è per l'utente, non un secondo canale di dati.
- **Iterare con `Items`** invece di scrivere cicli dentro il plugin, quando
  il sottografo a valle deve trattare un elemento alla volta: errori e
  risultati restano per elemento.
