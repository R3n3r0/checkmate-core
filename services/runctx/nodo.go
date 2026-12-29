package runctx

import "context"

// Nodo è il nodo che l'engine sta eseguendo.
type Nodo struct {
	ID uint
	// Iterazione è vuota fuori dai cicli, "3" al terzo elemento, "1.2" nei
	// cicli annidati (come flow.NodeResult.Iterazione).
	Iterazione string
}

type chiaveNodo struct{}

// ConNodo mette il nodo nel contesto della sua esecuzione.
func ConNodo(ctx context.Context, n Nodo) context.Context {
	return context.WithValue(ctx, chiaveNodo{}, n)
}

// NodoDi ritorna il nodo del contesto.
func NodoDi(ctx context.Context) (Nodo, bool) {
	n, ok := ctx.Value(chiaveNodo{}).(Nodo)
	return n, ok && n.ID != 0
}
