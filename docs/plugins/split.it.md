# split

Categoria `transform`, binario `split` (`plugins/split`), runtime subprocess.
Non apre connessioni e non ha segreti: basta un rootfs base.

## Cosa fa

Prende una lista e fa girare i nodi successivi **una volta per elemento**:
con tre indirizzi in ingresso, il `port-scan` collegato a valle gira tre
volte, ogni volta con un indirizzo solo. È il modo di dire "per ogni host
fai questo".

La lista può arrivare:

- già pronta, da un nodo a monte (le porte aperte di una scansione, i
  sottodomini, gli host di una CMDB letti con [http](http.md));
- dentro un oggetto più grande: `path` indica dove (`hosts`, `data.items`);
- come testo, per esempio `"192.0.2.10, 192.0.2.11"`: `separator` dice come
  dividerlo. Gli spazi attorno ai pezzi e i pezzi vuoti vengono tolti.

L'iterazione la fa l'engine del flow: split restituisce gli elementi e i nodi
raggiungibili da lui vengono rieseguiti per ognuno, fino al primo
[collect](collect.md), che riunisce i risultati e prosegue una volta sola.
Per un CSV c'è [csv](csv.md), che fa la stessa cosa riga per riga.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `path` | testo | vuoto | Percorso a punti della lista dentro il dato (`hosts`, `data.0.items`). Vuoto = il dato stesso |
| `separator` | testo | — | Solo se il dato è testo: con cosa dividerlo (`,`, `;`, `\n` per una voce per riga). Obbligatorio con un testo |

Un percorso inesistente o un dato che non è né lista né testo fanno fallire
il nodo con un errore che lo dice.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `in` | any | La lista, l'oggetto che la contiene o il testo da dividere (obbligatorio) |
| uscita `out` | any | Un elemento per giro |

Nell'esito salvato compare anche `conteggio`, il numero di elementi; durante
il ciclo i nodi a valle ricevono solo l'elemento corrente.

### Prima e dopo

Con `{"path": "hosts"}`:

```json
{"hosts": [{"name": "www.example.com"}, {"name": "api.example.com"}]}
```

diventa due giri; sulla porta `out` arriva prima

```json
{"name": "www.example.com"}
```

e poi `{"name": "api.example.com"}`. Un `tls-check` con `host_path: "name"`
controlla un host per giro.

Con `{"separator": ","}` il testo `"192.0.2.10, 192.0.2.11, 192.0.2.12"`
diventa tre giri: `"192.0.2.10"`, `"192.0.2.11"`, `"192.0.2.12"`.

## Esempi

Una scansione per ogni host di un elenco, poi un report unico:

```
constant ──out──▶ split ──out──▶ port-scan ──findings──▶ collect ──out──▶ markdown-report ──report──▶ notify
  value: "192.0.2.10, 192.0.2.11, 192.0.2.12"     split: {"separator": ","}
```

Gli host di una CMDB, un controllo TLS per host:

```
http (GET) ──out──▶ split {"path": "hosts"} ──out──▶ tls-check {"host_path": "name"} ──findings──▶ collect ──▶ markdown-report
```

Un dominio per riga (`{"separator": "\\n"}` nella config, cioè la sequenza
`\n` scritta nel form): `constant ──▶ split ──▶ dns-mail ──▶ collect ──▶ markdown-report`.

## Limiti

- Al massimo 1000 elementi per ciclo: oltre, il run è `FAILED`, ma i primi
  1000 vengono elaborati. Per liste lunghe conviene ridurle prima con
  [list-ops](list-ops.md) (`where`, `dedup`, `slice`).
- Una lista vuota non avvia nessun giro: i nodi a valle non partono e il
  `collect` risulta saltato (nel runtime subprocess).
- Il separatore è un testo esatto, non un'espressione regolare.
- Un errore in un giro interrompe quel giro, non gli altri; il run risulta
  comunque `FAILED`.

## Vedi anche

[collect](collect.md) per chiudere il ciclo, [csv](csv.md) per iterare le
righe di una tabella, [list-ops](list-ops.md) per filtrare la lista prima,
[extract](extract.md) per prendere la lista da un oggetto più grande.
