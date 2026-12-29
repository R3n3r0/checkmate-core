# Come fare una review di sicurezza

checkmate esegue codice di terzi e scansioni di rete per conto di chi usa
l'API: un errore di sicurezza qui diventa traffico verso host che nessuno
ha autorizzato, o un segreto che esce. Questa è la procedura per rivedere
una modifica e per la review periodica di tutto il sistema. I risultati
vanno in [SECURITY.md](SECURITY.md).

## Quando

- **Ogni modifica** che tocca una delle superfici sotto: la checklist della
  superficie, più `make security`.
- **Ogni funzione nuova** che sceglie bersagli, porta segreti o fa entrare
  dati da fuori: una review indipendente (vedi sotto) prima del merge, con
  i risultati in una sezione di SECURITY.md.
- **Ogni trimestre** e prima di un rilascio: la review completa, aggiornando
  la tabella di stato di SECURITY.md con il commit di riferimento.

## 1. Controlli automatici: `make security`

| Controllo | Cosa trova |
|---|---|
| `go vet` | errori comuni, contesti persi |
| `govulncheck` (versione fissata) | vulnerabilità note nelle dipendenze Go **raggiunte dal codice**, non solo presenti in go.mod |
| `gosec` | pattern rischiosi nel Go: SQL costruito a mano, `exec` con input, permessi dei file, TLS senza verifica. Molti falsi positivi negli scanner (che *devono* aprire connessioni): ogni eccezione va motivata con `#nosec G… — motivo` |
| `npm audit --omit=dev` | vulnerabilità note nelle dipendenze della console che finiscono nel bundle |
| fuzzing (`FUZZTIME`, default 30s) | `FuzzSostituisciParametri` (un valore di parametro non aggiunge chiavi alla config), `FuzzHostScoperti` (la scoperta non produce host vuoti, doppi o oltre il tetto) |

La CI esegue già `go vet`, i test e `govulncheck`. Il resto si lancia a mano
o in un job notturno, perché il fuzzing non ha una durata fissa.

Sull'immagine Docker: `trivy image checkmate:dev` (lo stesso trivy dei
plugin) per i pacchetti del sistema base, nmap, nuclei e ZAP compresi.

## 2. checkmate su se stesso

Lo scanner sa già controllare quello che è. Un workflow "Autocontrollo",
con parametri, da tenere pianificato su un'istanza di prova:

- `container-scan` sull'immagine pubblicata;
- `iac-scan` sul repository (Dockerfile, docker-compose, manifest);
- `zap-baseline`, `http-headers` e `tls-check` sulla console di un'istanza
  di prova, con l'SSO o il token di prova;
- `js-secrets` sul bundle di `web/dist`.

I finding finiscono nel suo inventario come quelli di qualunque altro
asset, con SLA e storia.

## 3. Checklist per superficie

Per ogni superficie, la domanda è sempre la stessa: **chi controlla questo
dato, e cosa succede se è ostile?**

**API e ruoli** (`middleware/`, `controller/`)
- La route nuova è nella specifica OpenAPI (lo verifica un test) e sotto il
  ruolo giusto: le scritture non sono del viewer, l'amministrazione dei
  plugin, delle impostazioni e del backup è dell'admin.
- La risposta non porta errori del database, token o segreti
  (`internalError`).
- Un body o una lista ha un tetto; una lista che cresce ha una pagina.
- Ogni scrittura finisce nell'audit log; chi la fa è in `attoreDi`.

**Bersagli** (parametri, inventario, trigger)
- Un host può entrare nei bersagli di un trigger solo se una persona l'ha
  confermato, o se una sorgente dichiarata inventario (`confirm: true`) lo
  conosce. Un plugin, un finding o una risposta HTTP non bastano.
- Un giro su molti bersagli si può fermare, e ricontrolla prima di ogni
  run.
- Un valore che arriva da fuori non cambia la forma della config di un
  nodo (solo valori, mai chiavi o tipi).

**Segreti** (`plugins/segreti`, impostazioni)
- Un segreto viaggia per nome di variabile, mai per valore, nei workflow,
  negli export, nei run e nei log.
- Un plugin che manda un segreto a un host scelto nel workflow passa da
  `segreti.Legato`.

**Plugin e sandbox** (`pluginhost/`)
- Un plugin nuovo dichiara rete, stato e capability nel manifest, e il
  rootfs contiene solo quello che serve.
- I dati che riceve da un bersaglio sono ostili: tetti di dimensione, parse
  difensivo, niente path dal bersaglio senza `filepath.Rel`.
- Le connessioni passano da netguard (link-local e metadata cloud sempre
  bloccati).

**Console** (`web/ui`)
- Niente `dangerouslySetInnerHTML` né `window.open` con un URL dai dati.
- Un file importato (playbook) si valida sul server, non solo nel browser.

**Più istanze e stato**
- Un job periodico nuovo è idempotente o prende un turno (come i trigger):
  con due istanze non deve fare due volte un'azione con effetti fuori, per
  esempio una notifica o un ticket.

## 4. Review indipendente

Per una funzione nuova, una seconda lettura che **non parte dalle
conclusioni di chi l'ha scritta**: riceve il diff e il modello di minaccia,
non la spiegazione del perché è sicuro. Può essere una persona o un agente
(Claude Code con un subagente in sola lettura) con questo mandato:

1. elencare le ipotesi di attacco per la superficie (la checklist sopra);
2. verificare ognuna leggendo il codice: `file:riga`, scenario concreto,
   correzione;
3. riportare a parte le ipotesi scartate e perché: dicono cosa è stato
   guardato.

Le ipotesi confermate diventano correzioni con un test che le ripete; le
scartate vanno in SECURITY.md fra le verificate, così la review dopo non
le rifà da capo.

## 5. Registrare il risultato

In SECURITY.md:

- una sezione per la funzione: scelte, tetti, cosa resta aperto;
- la tabella di stato aggiornata (aperto, mitigato, chiuso) con il commit;
- i punti aperti con un responsabile, o nella roadmap.
