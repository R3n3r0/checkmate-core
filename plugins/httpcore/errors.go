// Package httpcore e' il client HTTP riusabile dello scanner: un solo
// *http.Client su un *http.Transport derivato da netguard (Dialer controllato,
// proxy d'ambiente spento), con TLS centralizzato, rate-limit per-host, cache
// di run opzionale, lettura del corpo limitata e gestione del 429/503.
//
// Sostituisce i nuovoClient identici sparsi fra i plugin web (webcrawl,
// httpheaders, webfingerprint, webmisconfig, httpexposure, jssecrets) e le
// relative var radiciTLS. Non reintroduce mai il proxy d'ambiente e non aggira
// il Dialer di netguard: ogni connessione, e ogni redirect, ripassa di li'.
package httpcore

import "errors"

// ErrRallenta e' l'errore (riconoscibile con errors.Is) restituito quando il
// server risponde 429 o 503: chi chiama dovrebbe aumentare il delay fra le
// richieste invece di insistere.
var ErrRallenta = errors.New("il server chiede di rallentare (aumentare delay_ms)")
