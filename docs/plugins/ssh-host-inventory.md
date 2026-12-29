# ssh-host-inventory

Categoria `inventory`, binario `ssh-host-inventory` (`plugins/sshhostinventory`),
runtime subprocess. Non richiede comandi di sistema: il client SSH è nel
binario (golang.org/x/crypto/ssh, BSD-3) e basta un rootfs base.

## Cosa fa

Entra in un host Linux via SSH con un account **in sola lettura** fornito
dall'operatore ed esegue un **elenco fisso** di comandi di interrogazione:

| Controllo (`checks`) | Comandi | Cosa ricava |
|---|---|---|
| sempre | `cat /etc/os-release` (o `/usr/lib/os-release`), `uname -snrm` | Distribuzione, release, kernel, hostname, architettura |
| `packages` | `dpkg-query -W`, `rpm -qa --qf`, `cat /lib/apk/db/installed` | Pacchetti installati con versione, pacchetto sorgente e architettura |
| `listening` | `ss -H -tuln`; se manca, `cat /proc/net/{tcp,tcp6,udp,udp6}` | Socket in ascolto |
| `updates` | `apt-get -s upgrade`, `dnf`/`yum -q -C --security check-update`, `zypper --no-refresh patch-check` | Aggiornamenti in attesa e quanti sono di sicurezza |
| `reboot` | `test -e /var/run/reboot-required`, `needs-restarting -r`, `zypper needs-rebooting` | Riavvio richiesto |
| `sshd` | `sudo -n sshd -T` (solo con `sudo: true`) | Configurazione effettiva di sshd |

Ogni comando gira in una sessione propria, con `LC_ALL=C`, un tetto
all'uscita (32 MiB per i pacchetti, 1 MiB per gli altri) e un timeout. Nessun
comando scrive sul sistema: `apt-get -s` simula, `dnf -C` e `zypper
--no-refresh` usano la cache dei metadati senza aggiornarla.

**La config sceglie quali controlli fare, mai cosa eseguire.** Un campo
"comando" farebbe di chiunque possa modificare un workflow un utente con una
shell su tutti gli host dell'inventario.

La release si confronta con [endoflife.date](https://endoflife.date)
(libreria `plugins/eol`, con cache e tabella embedded) per Debian, Ubuntu,
RHEL, CentOS, Rocky, AlmaLinux, Oracle Linux, Amazon Linux, Fedora, Alpine,
SLES e openSUSE Leap. Conta solo `ID` di os-release, non `ID_LIKE`: una
derivata (Linux Mint) ha cicli suoi e resta senza esito.

L'inventario dei pacchetti esce nella forma di
[package-inventory](package-inventory.md), con l'**ecosistema OSV** della
release su ogni riga (`Debian:12`, `Ubuntu:22.04:LTS`, `Alpine:v3.20`,
`Rocky Linux:9`, `AlmaLinux:9`, `SUSE:Linux Enterprise Server 15 SP6`,
`openSUSE:Leap 15.6`) e, per default, il nome e la versione del **pacchetto
sorgente**, cioè quelli con cui OSV indicizza le distribuzioni: `libssl3`
diventa `openssl`. [osv-lookup](osv-lookup.md) lo legge senza
configurazione, e per la prima volta anche un parco rpm ha le sue
vulnerabilità.

## Configurazione

| Campo | Tipo | Default | Descrizione |
|---|---|---|---|
| `host` | stringa | — | IP o hostname. Vuoto = preso dalla porta `host` |
| `host_path` | stringa | — | Campo da cui leggere l'host se in ingresso arriva un oggetto |
| `port` | intero | 22 | Porta SSH |
| `user` | stringa | — | **Obbligatorio.** Account dedicato all'inventario |
| `password_env` | stringa | — | Nome della variabile d'ambiente con la password |
| `private_key_env` | stringa | — | Nome della variabile con la chiave privata (PEM o OpenSSH) |
| `passphrase_env` | stringa | — | Nome della variabile con la passphrase della chiave |
| `known_hosts` | stringa | — | Righe known_hosts con le chiavi attese (anche hashed, con `@revoked`) |
| `host_key_fingerprints` | lista | — | Impronte `SHA256:...` accettate (`ssh-keygen -lf`) |
| `checks` | lista | tutti tranne `sshd` | `packages`, `listening`, `updates`, `reboot`, `sshd` |
| `sudo` | booleano | false | Permette il solo `sudo -n sshd -T`; obbligatorio per `sshd` |
| `osv_names` | stringa | `source` | `source` (pacchetto sorgente) o `binary` |
| `max_packages` | intero | 20000 | Tetto alle righe dell'inventario, massimo 100000 |
| `skip_eol` | booleano | false | Non confronta la release con endoflife.date |
| `eol_source` | stringa | `online` | `online`: endoflife.date via netguard, con la tabella embedded se non risponde entro 10 secondi. `embedded`: solo la tabella |
| `timeout_ms` | intero | 15000 | Connessione e handshake, massimo 60000 |
| `command_timeout_ms` | intero | 60000 | Per comando, massimo 300000 |

Servono almeno una fra `password_env` e `private_key_env`, e almeno uno fra
`known_hosts` e `host_key_fingerprints`. I campi `*_env` contengono il
**nome** della variabile, che va elencata anche in `PLUGIN_ENV_ALLOW`; un
valore che non ha la forma di un nome viene rifiutato, per non scrivere una
password nella config per sbaglio. Valori fuori scala e campi sconosciuti
vengono rifiutati.

## Ingressi e uscite

| Porta | Tipo | Contenuto |
|---|---|---|
| ingresso `host` | `any` | Host da inventariare: stringa, oggetto con `host_path` o con un campo `host`; uno per giro a valle di [split](split.md) o [csv](csv.md) |
| uscita `packages` | `inventory` | `asset`, `manager`, `ecosystem`, `names`, `truncated` e `packages`: righe `name`, `version`, `ecosystem`, `binary`, `arch` |
| uscita `listening` | `portlist` | Porte TCP in ascolto fuori dal loopback, ordinate: la forma di `open_ports` di [port-scan](port-scan.md) |
| uscita `facts` | `any` | `os`, `eol`, `packages` (conteggio), `listening` (tutti i socket), `updates`, `reboot_required`, `sshd` (le direttive rilevanti), `checks` (stato di ogni controllo: `ok`, `error`, `n/a`, `off`), `warnings` |
| uscita `findings` | `findings` | Finding `host-config` e `os-eol` |

`packages` e `listening` mancano se il loro controllo non è attivo o è
fallito. Connessione, verifica della chiave host e autenticazione fallite
fanno fallire il nodo.

## Finding

Asset: l'host come indicato.

| Kind | Key | Severità | Significato |
|---|---|---|---|
| `os-eol` | `os-eol/<slug>/<ciclo>` | `medium`; `high` se scaduta da più di un anno e senza supporto esteso | Release fuori supporto ordinario secondo endoflife.date (`os-eol/debian/10`, `os-eol/centos/7`). `evidence.extended_only` dice se c'è ancora un supporto a pagamento (ELTS, ESM) |
| `host-config` | `security-updates-pending` | `medium` | Aggiornamenti di sicurezza non installati. I conteggi e i primi 50 pacchetti stanno in evidence, non nel titolo |
| `host-config` | `reboot-required` | `low` | Aggiornamenti installati in attesa di riavvio |
| `host-config` | `sshd/permit-root-login` | `medium` | `PermitRootLogin yes` |
| `host-config` | `sshd/permit-empty-passwords` | `high` | `PermitEmptyPasswords yes` |
| `host-config` | `sshd/password-authentication` | `low` | `PasswordAuthentication yes` |
| `host-config` | `sshd/hostbased-authentication` | `medium` | `HostbasedAuthentication yes` |
| `host-config` | `sshd/x11-forwarding` | `low` | `X11Forwarding yes` |
| `host-config` | `sshd/max-auth-tries` | `low` | `MaxAuthTries` oltre 6 |

Apt conta come aggiornamenti di sicurezza quelli che arrivano da un'origine
`*-security`; dnf e yum quelli di `--security`; zypper le patch di categoria
security.

L'uscita `findings` **non** viene emessa se un controllo attivo che produce
finding non ha un esito certo: release non letta, fonte EOL illeggibile,
comando degli aggiornamenti, del riavvio o di sshd fallito o scaduto. Il
motivo è in `facts.warnings`. Un controllo che non si applica all'host (apk
non distingue gli aggiornamenti di sicurezza, `needs-restarting` non
installato, una distribuzione non coperta da endoflife.date) è invece un
esito stabile: i finding si emettono e la tabella dice perché quel controllo
manca.

## Esempi

Gli stessi esempi del manifest: nella console, il dettaglio del plugin
permette di applicarne la config al nodo.

### Vulnerabilità dei pacchetti di un server Debian

```json
{"host": "web01.example.com", "user": "inventory", "private_key_env": "INVENTORY_SSH_KEY",
 "known_hosts": "web01.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9mJwjrTzgD6zEii7xtoqab8UqCDXk9SMKU5UllFOqA"}
```

L'uscita `packages` porta l'ecosistema `Debian:12` e i nomi sorgente:
[osv-lookup](osv-lookup.md) cerca le vulnerabilità, [kev-check](kev-check.md)
e [risk-score](risk-score.md) le ordinano, [jira-ticket](jira-ticket.md) apre
i ticket.

```
ssh-host-inventory ──packages──▶ osv-lookup ──findings──▶ kev-check ──▶ risk-score ──▶ jira-ticket
```

### Porte in ascolto contro quelle viste da fuori

```json
{"user": "inventory", "password_env": "INVENTORY_SSH_PASSWORD",
 "host_key_fingerprints": ["SHA256:OI2JPrrTzKPRMkpK6QWOgtMKFpSVO98S/tJkxjhip6c"], "checks": ["listening"]}
```

[expect](expect.md) confronta l'uscita `listening` con `open_ports` di
[port-scan](port-scan.md): una porta in ascolto che port-scan non vede è
filtrata dal firewall, una che port-scan vede e l'host no è un altro host o
un NAT. [alert](alert.md) avvisa quando il confronto cambia.

```
port-scan ──result──▶ ssh-host-inventory ──listening──▶ expect ◀──open_ports── port-scan
                                                            └──▶ alert
```

### Igiene del parco Linux con sshd -T

```json
{"host_path": "host", "user": "inventory", "private_key_env": "INVENTORY_SSH_KEY",
 "known_hosts": "*.corp.example ssh-ed25519 AAAA...", "sudo": true,
 "checks": ["updates", "reboot", "sshd"], "eol_source": "embedded"}
```

Un [csv](csv.md) con colonna `host` fa girare il nodo una volta per server.
L'utente deve poter lanciare **solo** `sshd -T` senza password:

```
# /etc/sudoers.d/inventory
inventory ALL=(root) NOPASSWD: /usr/sbin/sshd -T
```

[collect](collect.md) riunisce aggiornamenti in attesa, riavvii e
configurazioni sshd deboli, [remediation-advisor](remediation-advisor.md)
propone i passi e [markdown-report](markdown-report.md) li raccoglie.

```
csv (host) ──out──▶ ssh-host-inventory ──findings──▶ collect ──▶ remediation-advisor ──▶ markdown-report
```

## Limiti

- Solo Linux con dpkg, rpm o apk. Altre distribuzioni hanno release, socket e
  EOL (se coperte) ma non pacchetti, aggiornamenti né riavvio.
- Gli aggiornamenti in attesa dipendono dai metadati già presenti sull'host:
  il plugin non esegue `apt-get update` né `dnf makecache`, che scrivono.
  Un host con gli indici vecchi sottostima.
- Red Hat Enterprise Linux non ha un ecosistema OSV ricavabile da
  os-release (OSV vuole anche il repository): le righe escono senza
  `ecosystem` e osv-lookup le salta, a meno di indicarlo nella sua config.
  Rocky e AlmaLinux sì.
- `needs-restarting` richiede dnf-utils o yum-utils: senza, il riavvio di un
  host RHEL non è valutabile.
- `sshd -T` richiede root; senza `sudo` il controllo non si fa. Il plugin usa
  `sudo -n`: una regola che chiede la password fa fallire il controllo, non
  resta in attesa.
- `/proc/net` non dice quale processo ascolta; nemmeno `ss` senza root.
- L'inventario è quello dell'host, non dei container che ci girano: per le
  immagini c'è [container-scan](container-scan.md).

## Sicurezza

- **Legame segreto-host**: la password va solo agli host legati (per una flotta, `NOME@*.corp.example.com` o `NOME@10.0.0.0/8`); chiave privata e passphrase non servono, perché il server riceve solo una firma. La variabile deve essere legata all'host in `PLUGIN_SECRET_HOSTS` (`NOME@host`, vedi [SECURITY](../SECURITY.md#legame-segreto-host)): senza legame il segreto non parte e il nodo fallisce.
- **Chiave host obbligatoria**, da known_hosts o da impronte: niente fiducia
  alla prima connessione (TOFU). La negoziazione si limita ai tipi di chiave
  noti per l'host, così una chiave ed25519 nuova non manda in errore un
  known_hosts con la sola RSA. Una chiave diversa o revocata ferma il nodo
  prima dell'autenticazione, e l'errore riporta l'impronta vista (pubblica)
  per il confronto.
- **Nessun comando dalla config**: l'elenco è nel binario, e i test lo
  verificano. Il solo comando privilegiato è `sudo -n sshd -T`, e parte solo
  con `sudo: true`.
- I segreti arrivano solo da variabili d'ambiente il cui nome è in config:
  non compaiono mai in risultati, finding, log o errori. keyboard-interactive
  risponde solo alla domanda della password: OTP e cambi password restano
  senza risposta.
- L'uscita dei comandi viene dall'host ed è trattata come ostile: tetti di
  dimensione, caratteri di controllo tolti, campi troncati. stderr si scarta.
- Ogni connessione passa da `netguard.Dialer`: metadata cloud e link-local
  sono sempre bloccati, le reti private con `NETGUARD_BLOCK_PRIVATE=1`. Con
  `eol_source: online` anche la richiesta a endoflife.date passa da netguard.
- Account consigliato: un utente dedicato, senza privilegi di
  amministrazione, con la sola regola sudoers di `sshd -T` se serve. Nessuno
  dei comandi di inventario richiede root.

## Plugin collegati

- [osv-lookup](osv-lookup.md), [kev-check](kev-check.md),
  [vuln-priority-intel](vuln-priority-intel.md): vulnerabilità dei
  pacchetti e loro priorità.
- [package-inventory](package-inventory.md): lo stesso inventario, ma della
  macchina dove gira checkmate.
- [port-scan](port-scan.md), [expect](expect.md): confronto fra le porte in
  ascolto e quelle raggiungibili.
- [ssh-audit](ssh-audit.md): gli algoritmi offerti da sshd, visti da fuori e
  senza credenziali.
- [smb-audit](smb-audit.md), [ad-ldap-audit](ad-ldap-audit.md): `os-eol`
  per Windows con la stessa forma di Key.
- [compliance-map](compliance-map.md),
  [remediation-advisor](remediation-advisor.md): controlli dei framework e
  passi di correzione per `host-config` e `os-eol`.
