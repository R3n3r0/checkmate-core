#!/usr/bin/env bash
# Rigenera, dentro .gitignore, la lista dei nomi-cartella di plugins/*: sono i
# binari che un "go build ./plugins/<x>" senza -o lascia nella radice del
# repo. Mantenerla completa evita che un binario di un plugin nuovo finisca
# per sbaglio in git. Esegui dalla radice del repo dopo aver aggiunto o tolto
# un plugin: ./scripts/gitignore-plugin-bins.sh
# Portabile: bash 3.2 (macOS) e find BSD/GNU, nessun mapfile né -printf.
set -euo pipefail
cd "$(dirname "$0")/.."

inizio='# binari finiti in root da un "go build ./plugins/<x>" senza -o:'
nota='# la lista è i nomi-cartella di plugins/*, rigenerabile con scripts/gitignore-plugin-bins.sh'

# I nomi: una cartella diretta di plugins/ per riga, ordinati.
nomi="$(find plugins -mindepth 1 -maxdepth 1 -type d -exec basename {} ';' | LC_ALL=C sort -u)"

out="$(mktemp)"
saltalista=0
while IFS= read -r riga; do
  if [ "$saltalista" = 1 ]; then
    # salta la vecchia lista: la nota, le righe "/..." e le righe vuote, fino
    # alla prima riga diversa (che riprende il resto del file)
    case "$riga" in
      "$nota"|/*|'') continue ;;
      *) saltalista=0 ;;
    esac
  fi
  printf '%s\n' "$riga" >> "$out"
  if [ "$riga" = "$inizio" ]; then
    printf '%s\n' "$nota" >> "$out"
    printf '/%s\n' $nomi >> "$out"
    saltalista=1
  fi
done < .gitignore

mv "$out" .gitignore
echo "rigenerate $(printf '%s\n' $nomi | wc -l | tr -d ' ') voci in .gitignore"
