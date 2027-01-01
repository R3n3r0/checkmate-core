// Namespace "hub": il Workflow Hub, la pagina che elenca i playbook pronti da
// installare nei propri workflow.

import type { Bundle } from "../types";

export const bundle: Bundle = {
  en: {
    "hub.title": "Workflow Hub",
    "hub.subtitle": "Ready-made playbooks. Pick one and it becomes a workflow you can run and tweak.",
    "hub.search": "Search playbooks…",
    "hub.free": "Free",
    "hub.paid": "Paid",
    "hub.nodes": "{n} nodes",
    "hub.use": "Use",
    "hub.installing": "Adding…",
    "hub.installed": "«{name}» added to your workflows",
    "hub.installError": "Could not add the playbook",
    "hub.empty": "No playbooks match your search.",
    "hub.error": "Could not load the catalog.",
    "hub.feedNote": "These are the free, built-in playbooks. Paid playbooks from a curated feed are coming soon.",
  },
  it: {
    "hub.title": "Workflow Hub",
    "hub.subtitle": "Playbook già pronti. Scegline uno e diventa un workflow da eseguire e modificare.",
    "hub.search": "Cerca playbook…",
    "hub.free": "Gratis",
    "hub.paid": "A pagamento",
    "hub.nodes": "{n} nodi",
    "hub.use": "Usa",
    "hub.installing": "Aggiungo…",
    "hub.installed": "«{name}» aggiunto ai tuoi workflow",
    "hub.installError": "Impossibile aggiungere il playbook",
    "hub.empty": "Nessun playbook corrisponde alla ricerca.",
    "hub.error": "Impossibile caricare il catalogo.",
    "hub.feedNote": "Questi sono i playbook gratuiti inclusi. I playbook a pagamento da un feed curato arriveranno presto.",
  },
};
