package main

type config struct {
	Titolo string `json:"title"`
	// Severita' fissa dell'allarme.
	Severita string `json:"severity"`
	// SeveritaPath la legge invece dal dato in ingresso: e' cio' che permette a
	// un plugin di decidere da se' quanto e' grave cio' che ha trovato. Se il
	// percorso non porta a una severita' valida si ricade su Severita.
	SeveritaPath string `json:"severity_path"`
	// SommarioPath estrae la riga leggibile da mostrare; se vuoto si riassume
	// il dato in ingresso.
	SommarioPath string `json:"summary_path"`
	// SogliaMinima: sotto questa severita' il nodo non emette nulla e il ramo a
	// valle non viene eseguito.
	SogliaMinima string `json:"min_severity"`
	// ImprontaPath sceglie il campo che identifica l'allarme. Serve a
	// riconoscere che due esecuzioni hanno trovato LO STESSO problema: senza,
	// uno scanner continuo ripete lo stesso allarme a ogni giro. Se vuoto,
	// l'impronta e' l'hash del contenuto.
	ImprontaPath string `json:"fingerprint_path"`
}
