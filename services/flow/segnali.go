package flow

import "errors"

// inAttesa è implementata dall'errore con cui un nodo chiede di mettere il
// run in attesa invece di fallire (approval-gate@builtin e le approvazioni
// chieste dalla policy, vedi services/approvals.Attesa). L'interfaccia evita
// di importare il nodo.
//
// Un nodo in attesa resta WAITING con il suo output (le porte che ha già
// emesso, per esempio la richiesta da notificare): i nodi a valle di quelle
// porte girano, gli altri restano saltati. Il resto del run va avanti; i
// nodi barriera no, perché il run non è finito. Alla fine il run è WAITING
// (se nient'altro è fallito) e prosegue quando arriva la decisione, con le
// regole della ripresa: il nodo in attesa si riesegue, ciò che non dipende
// da lui si riusa.
type inAttesa interface{ InAttesa() bool }

// èAttesa dice se err chiede l'attesa del run.
func èAttesa(err error) bool {
	var a inAttesa
	return errors.As(err, &a) && a.InAttesa()
}

// attesaNeiCicli è implementata dall'attesa che vale anche dentro un giro
// di un ciclo: l'approvazione chiesta dalla policy per un nodo, legata al
// giro (services/approvals.Attesa con NeiCicli). Il giro resta WAITING, il
// ciclo incompleto (i collettori non girano) e il run WAITING; alla
// prosecuzione il ciclo riparte da capo, come in una ripresa.
type attesaNeiCicli interface{ AttesaNeiCicli() bool }

// èAttesaNeiCicli dice se l'attesa err vale anche dentro un ciclo.
func èAttesaNeiCicli(err error) bool {
	var a attesaNeiCicli
	return errors.As(err, &a) && a.AttesaNeiCicli()
}

// maxIterazioni limita quanti elementi un nodo può dare in pasto al flow: un
// CSV da un milione di righe manderebbe l'esecuzione fuori controllo.
const maxIterazioni = 1000
