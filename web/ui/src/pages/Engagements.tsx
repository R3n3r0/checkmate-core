// Gli ingaggi/perimetro (docs/DESIGN-AUDIT-PRODOTTO.md §1/§6): l'elenco per i
// team che li vedono, la creazione in bozza (perimetro + finestre + soglia di
// intrusività + riferimenti ai segreti), l'approvazione da parte di un'altra
// persona (no auto-approvazione, §2.4) e i risultati, cioè i run legati.
//
// Il perimetro è una textarea di bersagli come lo ScopeFormView di
// PolicyCard; le finestre come il RuleForm (una per riga, fuso IANA). Regola
// ferma (§2.5): si maneggiano SOLO i nomi NOME@host dei segreti, mai i valori.

import { useMemo, useState } from "react";
import { Plus } from "lucide-react";
import { PageHeader } from "@/components/layout/AppShell";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { EngagementCard } from "@/components/EngagementCard";
import { useEngagements } from "@/hooks/api";
import type { Engagement, EngagementStatus } from "@/api/types";
import { CreateForm } from "@/pages/engagements/create-form";
import { ResultsSheet } from "@/pages/engagements/results-sheet";

type Filtro = "tutti" | "attivi" | "bozze";

export default function Engagements() {
  const [dialogOpen, setDialogOpen] = useState(false);
  const [resultsId, setResultsId] = useState<number | null>(null);
  const [filtro, setFiltro] = useState<Filtro>("tutti");
  const q = useEngagements();

  const items = useMemo(() => {
    const all = q.data ?? [];
    if (filtro === "attivi") return all.filter((e) => e.stato === "attivo");
    if (filtro === "bozze") return all.filter((e: Engagement) => (["draft"] as EngagementStatus[]).includes(e.stato));
    return all;
  }, [q.data, filtro]);

  const bozze = (q.data ?? []).filter((e) => e.stato === "draft").length;

  return (
    <>
      <PageHeader
        title="Ingaggi"
        description="Ogni azione (difensiva o offensiva) vive dentro un ingaggio/perimetro approvato da una persona: fuori dal perimetro la policy nega, fuori dalla finestra chiede un'approvazione."
        actions={
          <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
            <DialogTrigger asChild>
              <Button size="sm">
                <Plus /> Nuovo ingaggio
              </Button>
            </DialogTrigger>
            <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
              <DialogHeader>
                <DialogTitle>Nuovo ingaggio</DialogTitle>
                <DialogDescription>Nasce in bozza: non decide nulla finché un'altra persona non lo approva.</DialogDescription>
              </DialogHeader>
              <CreateForm onCreated={() => setDialogOpen(false)} />
            </DialogContent>
          </Dialog>
        }
      />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Tabs value={filtro} onValueChange={(v) => setFiltro(v as Filtro)}>
          <TabsList>
            <TabsTrigger value="tutti">Tutti</TabsTrigger>
            <TabsTrigger value="attivi">Attivi</TabsTrigger>
            <TabsTrigger value="bozze">Bozze{bozze > 0 ? ` (${bozze})` : ""}</TabsTrigger>
          </TabsList>
        </Tabs>
      </div>
      {q.error ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : !q.data ? (
        <Card className="p-3">
          <RowsSkeleton rows={4} />
        </Card>
      ) : !items.length ? (
        <EmptyState title={filtro === "tutti" ? "Nessun ingaggio" : "Nessun ingaggio in questo stato"}>
          Crea un ingaggio per racchiudere in un perimetro approvato le azioni di un run.
        </EmptyState>
      ) : (
        <div className="grid gap-3 lg:grid-cols-2">
          {items.map((e) => (
            <EngagementCard key={e.id} e={e} onResults={setResultsId} />
          ))}
        </div>
      )}
      <ResultsSheet id={resultsId} onClose={() => setResultsId(null)} />
    </>
  );
}
