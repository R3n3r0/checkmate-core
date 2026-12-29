// Package imagekit e' la libreria comune dei plugin che lavorano su
// un'immagine container (image-trust, sbom-generate). Non e' un plugin.
//
// Contiene:
//
//   - il riferimento d'immagine, validato con la grammatica di
//     distribution/reference: [registry[:porta]/]repository[:tag][@sha256:...];
//   - il controllo preventivo di netguard sul registry, per un errore chiaro
//     prima di lanciare uno strumento che fa rete da se';
//   - le credenziali del registry lette da variabili d'ambiente e legate a un
//     solo registry;
//   - le variabili del proxy netguard per gli strumenti esterni e
//     l'esecuzione di uno strumento con un tetto all'output;
//   - la lettura dell'immagine dal nodo a monte (stringa o oggetto).
//
// Le regole sono quelle di container-scan, che le ha introdotte: un valore
// arrivato da un CSV come "--output=/x" non diventa mai un flag, le
// credenziali vanno solo al registry per cui sono state date e i segreti non
// compaiono negli errori.
package imagekit
