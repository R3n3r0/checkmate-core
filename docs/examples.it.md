# Esempi d'uso

checkmate è guidato dai **workflow**: un DAG tipato di plugin, dove i dati
passano sugli archi attraverso porte con un nome. Componi un workflow una volta
— nella console o via API — e poi lo esegui su richiesta o a scheduler. Questi
esempi mostrano i flussi più comuni, dall'inizio alla fine.

Tutte le chiamate API qui sotto assumono che il server sia in esecuzione (vedi
[Installazione da sorgente](install-manual.md) o [Docker](DOCKER.md)) e, se è
configurato un token, un header `Authorization: Bearer $API_TOKEN`.

![Un workflow in esecuzione in checkmate: fetch, detect, collect](images/run-demo.gif)

## 1. Scansionare l'esposizione di una web app

La catena classica: **fetch** di una URL, **detect** dei problemi nella
risposta e **collect** dei finding. `http-headers` scarica la pagina ed emette
le sue `responses`; `detect` le legge ed emette i `findings`; `collect` li
raccoglie in un'unica lista.

```json
POST /api/workflows
{
  "name": "web exposure",
  "nodes": [
    {"key": "fetch",  "name": "Headers", "plugin_id": "http-headers@subprocess",
     "config": {"url": "https://example.com"}},
    {"key": "scan",   "name": "Detect",  "plugin_id": "detect@subprocess",
     "config": {"min_severity": "low"}},
    {"key": "gather", "name": "Collect", "plugin_id": "collect@subprocess"}
  ],
  "edges": [
    {"from_key": "fetch", "from_port": "responses", "to_key": "scan",   "to_port": "responses"},
    {"from_key": "scan",  "from_port": "findings",  "to_key": "gather", "to_port": "in"}
  ]
}
```

Eseguilo e leggi lo stato del risultato:

```sh
curl -s -X POST -H "Authorization: Bearer $API_TOKEN" \
  http://127.0.0.1:8080/api/workflows/$WF_ID/run | jq .status
# "SUCCESS"
```

I finding finiscono sulla dashboard, raggruppati per host e ordinati per
gravità, ciascuno con uno SLA basato sul rischio:

![Finding raggruppati per host](images/findings.jpg)

Apri un finding per il dettaglio completo — descrizione, host interessato, prima
e ultima vista, la scadenza SLA, il workflow e il run che l'hanno prodotto, il
suo fingerprint stabile, e un pannello di triage per stato, assegnatario e note:

![Dettaglio di un finding e pannello di triage](images/finding-detail.png)

## 2. Comporre un workflow visualmente

Nella console, l'editor dei workflow mostra il DAG con le **porte di
input/output tipate** di ogni plugin. Gli archi sono validati prima dell'avvio
di un run: il tipo di una porta deve combaciare con quello della porta a cui si
collega, così cogli una catena rotta in fase di progettazione invece che a metà
scansione.

La stessa catena `http-headers → detect → collect` nell'editor — i dati passano
sugli archi tramite porte con nome e tipo (`responses`, `findings`):

![Il workflow d'esempio nell'editor, con porte tipate](images/workflow-editor.png)

Ogni plugin dichiara le sue porte e i suoi **effetti** (tocca la rete, il disco,
nulla). Il motore usa gli effetti per decidere cosa può girare in-process e cosa
va messo in sandbox.

## 3. Sfogliare e scegliere i plugin

Il catalogo elenca ogni plugin incluso con la sua categoria, il runtime e le
porte dichiarate. Scegli quelli che ti servono e inseriscili in un workflow —
fetcher, il motore di detection nativo, recon, correlazione, scoring e
reporting.

![Catalogo plugin](images/plugins.jpg)

Vedi la [reference dei plugin](PLUGINS.md) completa, una pagina per plugin, e i
[casi d'uso](CASI-D-USO.md) per capire quali plugin coprono quale parte della
tua superficie d'attacco.

## 4. Scansione continua

Un run singolo è un'istantanea; il senso di checkmate è il **processo**. Metti
un workflow a scheduler e ogni run viene correlato col precedente, così ogni
finding è etichettato *nuovo*, *cambiato*, *riaperto* o *risolto*. La dashboard
mostra l'esposizione attuale a colpo d'occhio, con lo storico per host.

![Dashboard](images/dashboard.jpg)

## Dove andare poi

- **[Installazione da sorgente](install-manual.md)** o **[con Docker](DOCKER.md)**.
- **[Casi d'uso e copertura](CASI-D-USO.md)** — mappa i plugin sulla tua superficie.
- **[Panoramica dell'architettura](OVERVIEW.md)** — l'API e il motore completi.
- **[Guida sviluppatore](plugin-dev/README.md)** — scrivi il tuo plugin.
