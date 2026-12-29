package httpcore

import (
	"context"
	"sync"
)

// Esegui lancia i compiti su un pool di al massimo `paralleli` worker,
// coordinati implicitamente col limiter (che i compiti usano via Fetch). Al
// primo errore annulla il contesto condiviso e smette di accodare; ritorna il
// primo errore, o l'errore del contesto se il chiamante ha annullato.
func (c *Client) Esegui(ctx context.Context, paralleli int, compiti []func(context.Context) error) error {
	if len(compiti) == 0 {
		return nil
	}
	if paralleli < 1 {
		paralleli = 1
	}
	if paralleli > len(compiti) {
		paralleli = len(compiti)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	lavori := make(chan func(context.Context) error)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var primo error

	for i := 0; i < paralleli; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for compito := range lavori {
				if err := compito(ctx); err != nil {
					mu.Lock()
					if primo == nil {
						primo = err
						cancel()
					}
					mu.Unlock()
				}
			}
		}()
	}

	for _, compito := range compiti {
		select {
		case <-ctx.Done():
			goto fine
		case lavori <- compito:
		}
	}
fine:
	close(lavori)
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if primo != nil {
		return primo
	}
	return ctx.Err()
}
