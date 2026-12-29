# 6. Test

Tre livelli, dal più veloce al più vicino alla produzione:

1. test di `Execute` in-process: logica, validazione, forma dell'output;
2. test end-to-end del protocollo: il binario compilato, caricato come lo
   carica l'host;
3. test di rete con `httptest` e netguard.

Gli esempi di questa pagina sono stati eseguiti contro uno scheletro generato
da `cmd/plugin-new` (`-name my-check -findings`).

## 1. Test di Execute

`Execute` è una funzione: si chiama direttamente. Lo scheletro genera
`main_test.go` con questo helper:

```go
// run esegue il plugin in-process, come farebbe il runtime .so.
func run(t *testing.T, cfg map[string]any, data map[string]any) (plugincontract.Output, error) {
	t.Helper()
	var raw json.RawMessage
	if cfg != nil {
		b, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		raw = b
	}
	return plugin{}.Execute(context.Background(), plugincontract.Input{Config: raw, Data: data})
}
```

I dati vanno controllati **dopo un giro per JSON**, perché è così che li
vedono i nodi a valle nel runtime subprocess (numeri `float64`, liste `[]any`,
oggetti `map[string]any`). Un test che controlla `out.Data["count"] == 3`
passa in-process e sbaglia in produzione, dove arriva `3.0`:

```go
func viaWire(t *testing.T, out plugincontract.Output) plugincontract.Output {
	t.Helper()
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("output non serializzabile: %v", err)
	}
	var back plugincontract.Output
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	return back
}
```

Cosa vale la pena provare:

- il manifest: `APIVersion`, nome, `ConfigSchema` JSON valido, porte uniche,
  porta `findings` di tipo `findings` se c'è;
- config dalla console e dato dalla porta d'ingresso;
- **input ostili**: bersaglio mancante, `-oN /etc/passwd`, spazi, tipo
  sbagliato sulla porta, valori oltre i tetti, campi sconosciuti. Ognuno deve
  dare un errore, non un risultato;
- `Render` nella forma che `UI.Type` richiede (`{"rows": [...]}` per `table`);
- ogni finding supera `Normalize()`;
- `ctx` annullato → errore.

Lo scheletro li ha già tutti (`TestManifest`, `TestExecuteDaConfig`,
`TestExecuteDaIngresso`, `TestExecuteRifiutaInputNonValidi`,
`TestExecuteRispettaCtx`).

Per uno strumento esterno, la riga di comando si prova a parte rendendo
sostituibile l'esecuzione, come fa `plugins/nmapscan`:

```go
// eseguiNmap e' sostituibile nei test: il dialogo con nmap si prova a parte,
// l'interpretazione dell'XML e' la parte che si sbaglia davvero.
var eseguiNmap = func(ctx context.Context, args []string) ([]byte, []byte, error) {
	return eseguiLimitato(ctx, maxStdoutNmap, "nmap", args...)
}
```

Il test sostituisce `eseguiNmap` con una funzione che verifica `args` e
ritorna un XML di esempio.

## 2. Test end-to-end del protocollo

Il binario si compila nel test, statico come in produzione:

```go
// buildSelf compila il package corrente come eseguibile statico, cioè come
// lo eseguirebbe il runtime subprocess.
func buildSelf(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("toolchain go non disponibile")
	}
	bin := filepath.Join(t.TempDir(), "plugin")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}
```

### Con il runtime dell'host (dentro questo repository)

`pluginhost.LoadSubprocessWithLimits` è la stessa funzione che usa l'host:
handshake, manifest, controllo di `api_version` e `Requires`, limiti. Senza
`RootDir` non serve essere root. I test di `pluginhost` usano lo stesso
schema (`buildTestPlugin` in `pluginhost/supervision_test.go`).

```go
//go:build unix

func TestViaHost(t *testing.T) {
	logger.InitLogger()
	bin := buildSelf(t)

	r, err := pluginhost.LoadSubprocessWithLimits(bin, pluginhost.DefaultLimits())
	if err != nil {
		t.Fatalf("caricamento: %v", err)
	}
	defer r.Close()
	if r.Manifest().Name != "my-check" {
		t.Fatalf("manifest inatteso: %+v", r.Manifest())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := r.Execute(ctx, plugincontract.Input{Config: json.RawMessage(`{"target":"127.0.0.1"}`)})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	// Dopo il giro per JSON gli oggetti sono map[string]any.
	res, ok := out.Data["result"].(map[string]any)
	if !ok || res["target"] != "127.0.0.1" {
		t.Fatalf("result inatteso: %#v", out.Data["result"])
	}

	// Un errore applicativo arriva come errore, e il processo resta vivo.
	if _, err := r.Execute(ctx, plugincontract.Input{}); err == nil {
		t.Fatal("senza bersaglio doveva fallire")
	}
	if _, err := r.Execute(ctx, plugincontract.Input{Config: json.RawMessage(`{"target":"::1"}`)}); err != nil {
		t.Fatalf("dopo un errore applicativo il plugin deve rispondere ancora: %v", err)
	}
}
```

Import: `context`, `encoding/json`, `os`, `os/exec`, `path/filepath`,
`testing`, `time`, `go-va-continous-scanner/logger`,
`go-va-continous-scanner/plugincontract`, `go-va-continous-scanner/pluginhost`.

Con `Limits` si provano anche i casi limite: `MaxMessageBytes` piccolo per
verificare che una risposta grande venga rifiutata, `StartupTimeout` corto
per un avvio lento. Per provare il plugin **dentro un rootfs** serve Linux e
root: `limits.RootDir = dir`, con `dir` un rootfs preparato da
`scripts/plugin-rootfs.sh` o costruito nel test (vedi
`pluginhost/rootfs_test.go`, che si salta da sé fuori da Linux o senza root).

### A mano, senza pluginhost

Fuori da questo repository `pluginhost` non è importabile (dipende da
logrus e da `golang.org/x/sys`). Il protocollo è abbastanza semplice da
parlarlo nel test; lo stesso test va bene per un plugin in un altro
linguaggio, cambiando solo il comando:

```go
func TestProtocollo(t *testing.T) {
	bin := buildSelf(t)
	cmd := exec.Command(bin)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stdin.Close() // EOF su stdin: serve.Serve termina
		cmd.Wait()
	}()
	rd := bufio.NewReader(stdout)

	readLine := func() []byte {
		t.Helper()
		line, err := rd.ReadBytes('\n')
		if err != nil {
			t.Fatalf("lettura da stdout: %v", err)
		}
		return line
	}
	call := func(w io.Writer, req plugincontract.WireRequest) plugincontract.WireResponse {
		t.Helper()
		b, _ := json.Marshal(req)
		if _, err := w.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
		var resp plugincontract.WireResponse
		if err := json.Unmarshal(readLine(), &resp); err != nil {
			t.Fatalf("risposta non JSON: %v", err)
		}
		return resp
	}

	var hs plugincontract.Handshake
	if err := json.Unmarshal(readLine(), &hs); err != nil || hs.Magic != plugincontract.HandshakeMagic || hs.APIVersion != plugincontract.APIVersion {
		t.Fatalf("handshake non valido: %+v (%v)", hs, err)
	}

	resp := call(stdin, plugincontract.WireRequest{Method: plugincontract.MethodManifest})
	if !resp.OK || resp.Manifest == nil || resp.Manifest.APIVersion != plugincontract.APIVersion {
		t.Fatalf("manifest: %+v", resp)
	}

	resp = call(stdin, plugincontract.WireRequest{
		Method: plugincontract.MethodExecute,
		Input:  &plugincontract.Input{Config: json.RawMessage(`{"target":"127.0.0.1"}`)},
	})
	if !resp.OK || resp.Output == nil {
		t.Fatalf("execute: %+v", resp)
	}

	resp = call(stdin, plugincontract.WireRequest{Method: "boh"})
	if resp.OK || resp.Error == "" {
		t.Fatalf("un metodo sconosciuto deve dare ok=false: %+v", resp)
	}
}
```

Import aggiuntivi: `bufio`, `io`. `ReadBytes` si blocca se il plugin non
risponde: il limite è quello di `go test -timeout`.

## 3. Rete: httptest e netguard

`httptest.NewServer` ascolta su `127.0.0.1`, che netguard ammette di default:
un plugin che usa `netguard.Client` si prova contro un server locale senza
modifiche. Il blocco stretto e quello dei metadata si provano così:

```go
func TestNetguardConHttptest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	// Di default il loopback è ammesso: httptest funziona.
	t.Setenv(netguard.EnvBloccaPrivati, "")
	resp, err := netguard.Client(5 * time.Second).Get(srv.URL)
	if err != nil {
		t.Fatalf("loopback rifiutato: %v", err)
	}
	resp.Body.Close()

	// Con il blocco stretto lo stesso server è irraggiungibile.
	t.Setenv(netguard.EnvBloccaPrivati, "1")
	if _, err := netguard.Client(5 * time.Second).Get(srv.URL); !errors.Is(err, netguard.ErrBloccato) {
		t.Fatalf("atteso ErrBloccato, ottenuto %v", err)
	}

	// I metadata cloud sono bloccati sempre, anche via redirect.
	t.Setenv(netguard.EnvBloccaPrivati, "")
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redir.Close()
	if _, err := netguard.Client(5 * time.Second).Get(redir.URL); !errors.Is(err, netguard.ErrBloccato) {
		t.Fatalf("redirect verso i metadata non bloccato: %v", err)
	}
}
```

Nel test del plugin vero si chiama `Execute` con la URL del server di test,
come in `plugins/httpcall/httpcall_test.go`. Vale la pena provare:

- risposta normale e risposta oltre il tetto di lettura;
- redirect verso `169.254.169.254` → `errors.Is(err, netguard.ErrBloccato)`;
- che un segreto nella URL (`/hook/T0KEN?k=SEGRETO`) non compaia nel
  messaggio d'errore, né per uno status ≥ 400 né per una connessione
  rifiutata (`http://127.0.0.1:1/...`);
- il timeout, con un handler che dorme più del `timeout_ms` configurato.

`t.Setenv` non è compatibile con `t.Parallel()`: i test che toccano
`NETGUARD_BLOCK_PRIVATE` non vanno parallelizzati.

## Eseguire i test

```sh
go test ./plugins/my_check             # i test del plugin
go vet ./plugins/my_check
go test ./...                          # tutto il repository, prima di proporre il plugin
```

I test che richiedono Linux, root o la toolchain Go si saltano da sé dove
mancano (`t.Skip`): conviene fare lo stesso.
