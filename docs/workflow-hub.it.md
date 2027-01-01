# Workflow Hub

Il Workflow Hub è una pagina della console che elenca **playbook** già pronti —
workflow completi che aggiungi con un click e poi esegui, pianifichi o modifichi.
Trasforma il foglio bianco in un workflow funzionante in pochi secondi.

## Come si usa

Apri **Workflow Hub** nella barra laterale, scegli un playbook e premi **Usa**.
Viene importato come nuovo workflow e si apre nell'editor, dove puoi rifinirlo,
eseguirlo sui tuoi asset o metterlo su pianificazione.

I playbook gratuiti inclusi:

- **Web quick check** — intestazioni HTTP, misconfigurazioni comuni e motore di
  detection dichiarativo su un bersaglio web.
- **Host & port recon** — scansione delle porte, banner dei servizi e verifica
  TLS di un host.
- **Dependency & CVE sweep** — inventario dei pacchetti, incrocio con OSV e
  punteggio di rischio delle dipendenze vulnerabili.
- **Subdomain takeover hunt** — enumerazione dei sottodomini, DNS penzolanti e
  controllo di takeover.

## Un playbook è solo un file

Un playbook è un file JSON in formato `checkmate.workflow/v1` (nodi + archi, senza
gli id del database). Esporta un qualsiasi workflow con
`GET /api/workflows/{id}/export`, tienilo sotto versione nel **tuo repository** e
importalo ovunque con `POST /api/workflows/import` (o dalla console).

Così team e sviluppatori possono conservare, versionare e condividere workflow dai
propri repository — anche **privati e proprietari** — indipendentemente dall'Hub.
Un playbook è portabile fra istanze di checkmate.

## Da dove arrivano i playbook

L'Hub legge il catalogo attraverso una **sorgente** sostituibile, quindi non gli
importa dove vive un playbook:

- **Incorporata** (questa edizione) — i playbook gratuiti nel binario.
- **Feed** (previsto, commerciale) — un catalogo remoto curato che può offrire
  playbook a pagamento dal repository di uno sviluppatore o fornitore.

Ogni voce porta una `source` e un `price`, mostrati sulla card: così un solo Hub
può presentare i playbook gratuiti inclusi accanto a un feed proprietario.
