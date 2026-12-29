#!/bin/sh
# Prepara il rootfs delle dipendenze di sistema di un plugin.
#
#   scripts/plugin-rootfs.sh <nome-rootfs> [comando...]
#
# Senza comandi prepara un rootfs base (/dev, /tmp, /proc, configurazione di
# rete): basta per un plugin che è un binario statico, come quelli prodotti da
# install-repo, ed è ciò che l'host richiede per i plugin non fidati.
#
# Copia i comandi indicati, con le librerie condivise di cui hanno bisogno,
# dentro PLUGIN_DEPS_DIR/<nome-rootfs>/. Il plugin viene poi eseguito in chroot
# lì dentro: le sue dipendenze NON vengono installate sull'host.
#
# Esempio:
#   scripts/plugin-rootfs.sh scanner-tools nmap
#   curl -X POST localhost:8080/api/plugins/install-repo \
#        -d '{"repo_url":"...","tag":"v1","rootfs":"scanner-tools"}'
#
# Il rootfs può anche essere popolato in altri modi — `apk --root <dir> add`,
# l'export di un'immagine container, un tarball di rootfs — purché il risultato
# sia un albero di directory autoconsistente. Questo script è la via più
# semplice quando i comandi sono già disponibili da qualche parte sulla macchina.
set -eu

DEPS_DIR="${PLUGIN_DEPS_DIR:-plugins/deps}"

if [ $# -lt 1 ]; then
    echo "uso: $0 <nome-rootfs> [comando...]" >&2
    exit 2
fi

name="$1"
shift

# Il nome non deve poter portare fuori dalla directory delle dipendenze.
case "$name" in
    */*|*\\*|..|.) echo "nome rootfs non valido: $name" >&2; exit 2 ;;
esac

root="$DEPS_DIR/$name"
mkdir -p "$root"

# Scheletro minimo. Senza /dev/null nemmeno un exec riesce: la libreria standard
# lo usa per redirigere gli stream non collegati, e dentro il chroot deve
# esistere. /tmp serve a qualunque strumento scriva file temporanei. /proc e' il
# punto di mount che l'host popola all'avvio del plugin.
mkdir -p "$root/tmp" "$root/dev" "$root/proc"
chmod 1777 "$root/tmp"
if [ "$(id -u)" = "0" ] && command -v mknod >/dev/null 2>&1; then
    [ -e "$root/dev/null" ]    || { mknod -m 666 "$root/dev/null"    c 1 3; }
    [ -e "$root/dev/zero" ]    || { mknod -m 666 "$root/dev/zero"    c 1 5; }
    [ -e "$root/dev/random" ]  || { mknod -m 666 "$root/dev/random"  c 1 8; }
    [ -e "$root/dev/urandom" ] || { mknod -m 666 "$root/dev/urandom" c 1 9; }
else
    echo "ATTENZIONE: senza privilegi non posso creare /dev/null nel rootfs;" >&2
    echo "            i plugin che avviano processi falliranno. Rilancia come root." >&2
fi

# Configurazione di rete minima. Senza resolv.conf la risoluzione dei nomi
# fallisce dentro il chroot, e uno scanner che riceve un hostname invece di un
# IP non combina nulla. È una copia: se cambia il resolver dell'host va
# rigenerata.
mkdir -p "$root/etc"
for f in /etc/resolv.conf /etc/hosts /etc/nsswitch.conf /etc/services /etc/protocols; do
    if [ -e "$f" ] && [ ! -e "$root$f" ]; then
        cp -L "$f" "$root/etc/" 2>/dev/null || true
    fi
done

# copia_dentro <file-sorgente> — replica il percorso assoluto dentro il rootfs.
copia_dentro() {
    src="$1"
    dst="$root${src}"
    [ -e "$dst" ] && return 0
    mkdir -p "$(dirname "$dst")"
    cp -L "$src" "$dst"
    chmod a+rx "$dst" 2>/dev/null || true
}

# copia_albero <directory> — come sopra, ma per un albero intero.
copia_albero() {
    src="$1"
    dst="$root${src}"
    [ -d "$dst" ] && return 0
    mkdir -p "$(dirname "$dst")"
    cp -a "$src" "$dst"
    echo "aggiunti a $root: dati di $src"
}

# Alcuni strumenti non sono solo il loro binario: senza i propri file di dati
# partono ma non funzionano. nmap senza nmap-service-probes non riconosce
# nessuna versione, ed è esattamente il motivo per cui lo si usa. Aspettarsi che
# lo sappia chi prepara il rootfs è una trappola, quindi lo si sa qui.
dati_noti() {
    case "$1" in
        nmap)  echo "/usr/share/nmap" ;;
        nikto) echo "/usr/share/nikto /etc/nikto" ;;
        # nuclei-scan legge i template solo da qui: si preparano con
        # nuclei -update-templates -update-template-dir /usr/share/nuclei-templates
        nuclei) echo "/usr/share/nuclei-templates" ;;
        *)     echo "" ;;
    esac
}

for cmd in "$@"; do
    bin=$(command -v "$cmd" 2>/dev/null || true)
    if [ -z "$bin" ]; then
        echo "comando non trovato sulla macchina: $cmd" >&2
        exit 1
    fi
    copia_dentro "$bin"

    # Le librerie condivise servono quanto il binario: senza, dentro il chroot
    # il comando non parte. I binari statici semplicemente non ne hanno, e ldd
    # esce con errore: non è una condizione di fallimento.
    if command -v ldd >/dev/null 2>&1; then
        libs=$(ldd "$bin" 2>/dev/null | sed -n -e 's|.*=> \(/[^ ]*\).*|\1|p' -e 's|^[[:space:]]*\(/[^ ]*\).*|\1|p' || true)
        for lib in $libs; do
            if [ -e "$lib" ]; then
                copia_dentro "$lib"
            fi
        done
    fi

    for d in $(dati_noti "$cmd"); do
        [ -d "$d" ] && copia_albero "$d"
    done

    echo "aggiunto a $root: $cmd ($bin)"
done

# Dati aggiuntivi indicati da chi prepara il rootfs, per gli strumenti che
# questo script non conosce.
for d in ${EXTRA_DATA:-}; do
    if [ -d "$d" ]; then
        copia_albero "$d"
    elif [ -e "$d" ]; then
        copia_dentro "$d"
        echo "aggiunto a $root: $d"
    else
        echo "percorso indicato in EXTRA_DATA inesistente: $d" >&2
        exit 1
    fi
done

echo "rootfs pronto: $root"
echo "installa il plugin con  \"rootfs\": \"$name\""
