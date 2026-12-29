import type { Engagement, EngagementTask } from "../types";
import { H, ago } from "./common";

// Ingaggi/perimetro di esempio (docs/DESIGN-AUDIT-PRODOTTO.md §1/§6). Verosimili
// ma inventati; i riferimenti ai segreti sono SOLO nomi NOME@host, mai valori.
export const MOCK_ENGAGEMENTS: Engagement[] = [
  {
    id: 101, team: "red-team", nome: "Esposizione portale clienti",
    descrizione: "Audit offensivo non distruttivo del portale clienti, autorizzato dal cliente fino a fine mese.",
    targets: ["app.esempio.it", "*.api.esempio.it", "203.0.113.0/24"],
    finestre: ["lun-ven 20:00-23:00 Europe/Rome", "sab,dom 00:00-24:00 Europe/Rome"],
    livello: "attivo-non-distruttivo", stato: "attivo",
    riferimenti_segreti: ["PORTALE_USER@app.esempio.it", "PORTALE_PASS@app.esempio.it"],
    versione: 3, creato_da: "laura@example.com", approvato_da: "marco@example.com",
    approvato_il: ago(48 * H), created_at: ago(120 * H), updated_at: ago(40 * H),
    can_approve: false, reason: 'si approva solo un ingaggio in bozza (è "attivo")',
  },
  {
    id: 102, team: "red-team", nome: "Recon reti interne DMZ",
    descrizione: "Enumerazione passiva della DMZ prima della finestra di manutenzione.",
    targets: ["10.20.0.0/16"], finestre: [],
    livello: "passivo", stato: "draft",
    riferimenti_segreti: [],
    versione: 1, creato_da: "laura@example.com",
    created_at: ago(6 * H), updated_at: ago(6 * H),
    // In demo chi guarda non ha creato questo ingaggio: può approvarlo.
    can_approve: true,
  },
  {
    id: 103, team: "sec", nome: "Audit MCP del team dati",
    descrizione: "Chiuso: enumerazione dei server MCP interni, conclusa.",
    targets: ["mcp.interno.esempio.it"], finestre: ["lun-ven 09:00-18:00 Europe/Rome"],
    livello: "attivo-non-distruttivo", stato: "chiuso",
    riferimenti_segreti: ["MCP_TOKEN@mcp.interno.esempio.it"],
    versione: 2, creato_da: "sofia@example.com", approvato_da: "marco@example.com",
    approvato_il: ago(400 * H), created_at: ago(500 * H), updated_at: ago(300 * H),
    can_approve: false, reason: 'si approva solo un ingaggio in bozza (è "chiuso")',
  },
];

// I run legati all'ingaggio, per ID d'ingaggio (dto.EngagementRunDTO).
export const MOCK_ENGAGEMENT_RUNS: Record<number, EngagementTask[]> = {
  101: [
    { id: 920, workflow_id: 2, status: "WAITING", started_at: ago(2 * H), ingaggio_versione: 3 },
    { id: 915, workflow_id: 2, status: "SUCCESS", started_at: ago(26 * H), finished_at: ago(25 * H), ingaggio_versione: 3 },
    { id: 902, workflow_id: 2, status: "FAILED", error: "fuori perimetro: evil.example.com non è negli ambiti dell'ingaggio", started_at: ago(50 * H), finished_at: ago(50 * H), ingaggio_versione: 2 },
  ],
  102: [],
  103: [{ id: 610, workflow_id: 5, status: "SUCCESS", started_at: ago(320 * H), finished_at: ago(319 * H), ingaggio_versione: 2 }],
};
