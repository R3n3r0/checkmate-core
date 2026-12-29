# constant

Categoria `transform`, binario `constant` (`plugins/constant`), runtime
subprocess. Non apre connessioni e non ha segreti: basta un rootfs base.

## Cosa fa

Emette un valore fisso scritto nella configurazione. Non ha ingressi: è un
punto di partenza. Serve a:

- dare un bersaglio a uno scanner senza scriverlo nella sua configurazione
  (comodo per riusare lo stesso workflow cambiando un nodo solo);
- partire da un elenco di host, che [split](split.md) trasforma in un giro
  per host;
- fornire un dato di riferimento, come le porte attese di un host per
  `baseline-diff`.

Il campo `value` si scrive come testo. Se il testo è JSON valido diventa la
struttura corrispondente (lista, oggetto, numero); altrimenti resta testo.
Quindi `example.com` emette il testo `"example.com"`, mentre
`["192.0.2.10", "192.0.2.11"]` emette una lista.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `value` | testo (area multiriga) | — | Obbligatorio. JSON oppure testo semplice |

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| uscita `out` | any | Il valore configurato |

### Prima e dopo

| `value` scritto nel form | Valore emesso su `out` |
|---|---|
| `example.com` | `"example.com"` |
| `["192.0.2.10", "192.0.2.11", "192.0.2.12"]` | lista di tre testi |
| `{"host": "192.0.2.10", "expected": [22, 443]}` | oggetto |
| `443` | il numero `443` |

## Esempi

Un elenco di host, una scansione per host, un report:

```
constant ──out──▶ split ──out──▶ port-scan ──findings──▶ collect ──out──▶ markdown-report
  value: ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
```

Un dominio come ingresso di dns-mail:

```
constant (value: example.com) ──out──▶ dns-mail.domain ──findings──▶ markdown-report ──report──▶ notify
```

Porte attese di un host, confrontate con quelle aperte:

```
constant ──out──▶ baseline-diff.baseline        value: {"host": "192.0.2.10", "expected": [22, 443]}
port-scan ──open_ports──▶ baseline-diff.open_ports
baseline-diff ──drift──▶ alert ──alert──▶ notify
```

## Limiti

- Il valore è statico: cambia solo modificando il workflow. Per un elenco
  che vive altrove (una CMDB, un file condiviso) conviene [http](http.md).
- Un testo che per caso è JSON valido viene interpretato: `true`, `null` o
  `123` diventano booleano, nullo e numero. Per forzare il testo si scrive
  fra virgolette: `"123"`.
- Non è il posto per segreti: il valore resta scritto nel workflow e
  compare nell'esito del run.

## Vedi anche

[split](split.md) per iterare una lista, [csv](csv.md) per un elenco con
più colonne, [merge](merge.md) per affiancare il valore a un altro dato.
