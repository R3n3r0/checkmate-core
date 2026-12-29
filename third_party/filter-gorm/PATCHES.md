# Modifiche rispetto all'upstream

Copia di `github.com/R3n3r0/filter-gorm` alla versione
`v0.0.0-20260620214457-12c41ee1ae87`, agganciata dal `replace` in `go.mod`.
Copiati solo `filter_helper/`, `go.mod`, `go.sum` e `LICENSE` (Apache 2.0).

1. Gli identificatori (tabelle, colonne, JOIN) erano quotati con i backtick, che
   PostgreSQL rifiuta: ogni lista filtrata falliva con `DB_TYPE=POSTGRES`. Ora
   sono quotati dal dialector GORM (`quoteColumn`, `quoteIdent`).
2. Su PostgreSQL `LIKE` non esiste per i tipi non testuali (`bigint ~~ unknown`):
   la ricerca full text su una colonna intera come `port` falliva. Ora le colonne
   non stringa sono convertite con `CAST(... AS TEXT)` (`likeOperand`).

Verificato con la suite `test/` contro PostgreSQL 16 e MySQL 8.4 in Docker.
Quando l'upstream accoglie le correzioni si può togliere il `replace`.
