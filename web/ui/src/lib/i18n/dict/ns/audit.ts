// Namespace "audit": il registro di audit delle operazioni del server.

import type { Bundle } from "../types";

export const bundle: Bundle = {
  en: {
    "aud.subtitle": "The operations that change the server's state, with outcome, role and, for those who signed in with SSO, the user.",
    "aud.empty": "Empty log",
    "aud.when": "When",
    "aud.request": "Request",
    "aud.status": "Outcome",
    "aud.who": "Who",
    "aud.object": "Object",
    "aud.origin": "Origin",
    "aud.footer": "{total} entries · page {page} of {pages}",
    "aud.prevPage": "Previous page",
    "aud.nextPage": "Next page",
  },
  it: {
    "aud.subtitle": "Le operazioni che modificano lo stato del server, con esito, ruolo e, per chi è entrato con SSO, l'utente.",
    "aud.empty": "Registro vuoto",
    "aud.when": "Quando",
    "aud.request": "Richiesta",
    "aud.status": "Esito",
    "aud.who": "Chi",
    "aud.object": "Oggetto",
    "aud.origin": "Origine",
    "aud.footer": "{total} voci · pagina {page} di {pages}",
    "aud.prevPage": "Pagina precedente",
    "aud.nextPage": "Pagina successiva",
  },
};
