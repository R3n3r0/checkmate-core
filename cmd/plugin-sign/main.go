// plugin-sign è l'utility per firmare i plugin con ed25519.
//
// Uso:
//
//	plugin-sign keygen -out mykey            # genera mykey.key (privata) e mykey.pub (pubblica)
//	plugin-sign sign -key mykey.key -in plugin.so   # stampa la firma base64 del binario
//
// La chiave pubblica (mykey.pub) va copiata nella PLUGIN_KEYS_DIR dell'host
// (default plugins/keys) per rendere fidata la firma. La firma va poi passata
// all'endpoint di install nel campo "signature".
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "sign":
		sign(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "uso:")
	fmt.Fprintln(os.Stderr, "  plugin-sign keygen -out <basename>")
	fmt.Fprintln(os.Stderr, "  plugin-sign sign -key <priv.key> -in <binario>")
}

func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "plugin-key", "basename dei file chiave da generare")
	fs.Parse(args)

	if err := generateKeyPair(*out); err != nil {
		fatal("%v", err)
	}
	fmt.Printf("chiave privata: %s.key\nchiave pubblica: %s.pub\n", *out, *out)
	fmt.Println("copia il .pub nella PLUGIN_KEYS_DIR dell'host per fidarti di questa chiave.")
}

// generateKeyPair scrive <out>.key (privata, 0600) e <out>.pub (pubblica).
//
// Non sovrascrive mai file esistenti: rigenerare per sbaglio una chiave già in
// uso la perderebbe per sempre, e i plugin firmati con lei non sarebbero più
// riproducibili. Con os.WriteFile, inoltre, un .key già presente con permessi
// larghi restava leggibile da tutti anche dopo la riscrittura.
func generateKeyPair(out string) error {
	keyPath, pubPath := out+".key", out+".pub"
	// Controllo preventivo su entrambi, per non lasciare una coppia a metà.
	for _, p := range []string{keyPath, pubPath} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%s esiste già: non lo sovrascrivo (scegli un altro -out o rimuovilo)", p)
		}
	}

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return fmt.Errorf("generazione chiave: %w", err)
	}
	if err := writeNewFile(keyPath, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return fmt.Errorf("scrittura chiave privata: %w", err)
	}
	if err := writeNewFile(pubPath, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		// Senza la pubblica la privata è inutilizzabile: meglio non lasciarla.
		_ = os.Remove(keyPath)
		return fmt.Errorf("scrittura chiave pubblica: %w", err)
	}
	return nil
}

// writeNewFile crea path con O_EXCL: fallisce se esiste già, link simbolici
// compresi, invece di troncarlo.
func writeNewFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

func sign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "file della chiave privata")
	inPath := fs.String("in", "", "binario del plugin da firmare")
	fs.Parse(args)
	if *keyPath == "" || *inPath == "" {
		usage()
		os.Exit(2)
	}

	priv, err := readPrivateKey(*keyPath)
	if err != nil {
		fatal("lettura chiave: %v", err)
	}
	data, err := os.ReadFile(*inPath)
	if err != nil {
		fatal("lettura binario: %v", err)
	}
	sig := ed25519.Sign(priv, data)
	fmt.Println(base64.StdEncoding.EncodeToString(sig))
}

func readPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec, err := base64.StdEncoding.DecodeString(trim(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("chiave non in base64: %w", err)
	}
	if len(dec) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("dimensione chiave privata non valida")
	}
	return ed25519.PrivateKey(dec), nil
}

func trim(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	return s
}

func fatal(format string, a ...interface{}) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}
