package plugins

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
)

// maxPluginSize limita la dimensione di un binario caricato via upload: il
// contenuto viene tenuto in memoria per verificarne la firma.
const maxPluginSize = 512 << 20

// checkData calcola il checksum di data e vi applica la policy di firma.
//
// I plugin fidati installati da remoto DEVONO avere una firma valida da una
// chiave fidata. Per i non fidati la firma è opzionale, ma se presente e non
// valida l'installazione è rifiutata.
func (s *Service) checkData(data []byte, o installOpts) (binaryCheck, error) {
	sum := sha256.Sum256(data)
	chk := binaryCheck{checksum: hex.EncodeToString(sum[:])}
	if o.requireSignature {
		if s.verifier == nil || !s.verifier.HasKeys() {
			return chk, fmt.Errorf("installazione di un plugin fidato richiesta ma nessuna chiave fidata è configurata")
		}
		id, err := s.verifier.Verify(data, o.signatureB64)
		if err != nil {
			return chk, fmt.Errorf("verifica firma fallita: %w", err)
		}
		chk.signerKeyID, chk.signed = id, true
	} else if o.signatureB64 != "" && s.verifier != nil {
		id, err := s.verifier.Verify(data, o.signatureB64)
		if err != nil {
			return chk, fmt.Errorf("firma fornita ma non valida: %w", err)
		}
		chk.signerKeyID, chk.signed = id, true
	}
	return chk, nil
}

// checkFile verifica un binario già su disco (percorsi locali dell'operatore e
// install-repo). Senza firma da verificare il checksum è best-effort, come
// prima: il loader poi fallirà comunque se il file non c'è.
func (s *Service) checkFile(path string, o installOpts) (binaryCheck, error) {
	if !o.requireSignature && (o.signatureB64 == "" || s.verifier == nil) {
		checksum, _ := fileChecksum(path)
		return binaryCheck{checksum: checksum}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return binaryCheck{}, err
	}
	return s.checkData(data, o)
}
