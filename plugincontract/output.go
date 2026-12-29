package plugincontract

import "encoding/json"

// Output è ciò che Execute ritorna.
type Output struct {
	// Data sono i valori esposti sulle porte di uscita, consumabili dai nodi a valle.
	Data map[string]any `json:"data,omitempty"`
	// Render è il payload per la UI dichiarativa (coerente con Manifest.UI).
	Render json.RawMessage `json:"render,omitempty"`

	// Items chiede all'host di eseguire il sottografo a valle UNA VOLTA PER
	// ELEMENTO, consegnando ogni volta l'elemento sulla porta ItemsPort. È come
	// si dà in pasto al flow un CSV riga per riga, o una lista di host uno alla
	// volta.
	//
	// Non è qualcosa che un plugin possa fare da sé: rieseguire i nodi a valle è
	// una decisione dell'engine, che altrimenti visita ogni nodo una volta sola.
	// Il plugin si limita a dichiarare "questi vanno iterati".
	//
	// Quando Items è valorizzato, Data viene ignorato per i nodi a valle: al
	// loro posto arriva l'elemento corrente. Resta utile per il riepilogo
	// mostrato all'utente.
	Items []any `json:"items,omitempty"`
	// ItemsPort è la porta su cui viene consegnato ogni elemento. Se vuota,
	// l'host usa la prima porta di uscita dichiarata nel manifest.
	ItemsPort string `json:"items_port,omitempty"`

	// State è il nuovo stato persistente del nodo, per i plugin che
	// dichiarano Manifest.State: un valore JSON qualunque (di solito un
	// oggetto chiave → valore), al massimo MaxStateBytes. Vuoto = lo stato
	// resta com'era; il letterale null lo cancella. L'host lo salva solo se
	// il nodo riesce, e lo toglie dall'esito del run: non compare nello
	// storico né arriva ai nodi a valle. Dentro un ciclo lo stato è in sola
	// lettura (i giri girano in parallelo e non c'è un "ultimo" da tenere):
	// restituirlo fa fallire il giro. Niente segreti: lo stato finisce nel
	// database e nei backup in chiaro.
	State json.RawMessage `json:"state,omitempty"`
}
