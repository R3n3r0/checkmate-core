// Barra superiore dell'editor: nome, team, avvisi, azioni (Descrivi, Aggiungi
// nodo, Riordina, Esporta, Versioni, Salva, Esegui) e apertura del pannello.

import { ArrowLeft, Download, History, Loader2, Network, PanelRight, Play, Plus, Save, Sparkles, AlertTriangle } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { RunStatusBadge } from "@/components/badges";
import { TeamField } from "@/components/TeamField";
import { downloadExport } from "@/lib/playbook";
import { errorText } from "@/lib/format";
import type { EditorState } from "./useEditorState";
import type { EditorView } from "./useEditorView";
import type { GraphActions } from "./useGraphActions";
import type { RunActions } from "./useRunActions";

export function Toolbar({ st, view, graph, run }: { st: EditorState; view: EditorView; graph: GraphActions; run: RunActions }) {
  const { nav, name, setName, touch, team, setTeam, readOnly, dirty, nodes, id, busy, setDrafting, setRevisions, setMobileSide } = st;
  const { incomplete, lastStatus } = view;
  return (
    <div className="flex flex-wrap items-center gap-2 border-b px-3 py-2">
      <Button variant="ghost" size="icon" className="size-8" onClick={() => nav("/workflows")} aria-label="Torna ai workflow">
        <ArrowLeft />
      </Button>
      <Input
        className="h-8 w-48 sm:w-64"
        placeholder="nome del flow"
        value={name}
        onChange={(e) => {
          setName(e.target.value);
          touch(false);
        }}
        aria-label="Nome del flow"
      />
      <TeamField
        value={team}
        disabled={!!readOnly}
        onChange={(t) => {
          setTeam(t);
          touch(false);
        }}
      />
      {dirty && (
        <span className="inline-flex items-center gap-1.5 rounded-md border border-sev-medium/40 bg-sev-medium/10 px-2 py-0.5 text-[11px] text-sev-medium" role="status">
          <span className="size-1.5 rounded-full bg-sev-medium" /> modifiche non salvate
        </span>
      )}
      {incomplete.length > 0 && (
        <Tooltip>
          <TooltipTrigger asChild>
            <span className="inline-flex items-center gap-1 rounded-md border border-sev-medium/40 bg-sev-medium/10 px-2 py-0.5 text-[11px] text-sev-medium">
              <AlertTriangle className="size-3" /> {incomplete.length} da collegare
            </span>
          </TooltipTrigger>
          <TooltipContent>{incomplete.map((n) => `${n.name}: ${n.missing.join(", ")}`).join(" · ")}</TooltipContent>
        </Tooltip>
      )}
      <div className="flex-1" />
      <Button size="sm" variant="ghost" onClick={() => setDrafting(true)} disabled={!!readOnly} title={readOnly ?? "Descrivi il workflow in italiano: il modello propone una bozza"}>
        <Sparkles /> <span className="hidden sm:inline">Descrivi</span>
      </Button>
      <Button size="sm" variant="secondary" onClick={graph.openAdd} title="Aggiungi nodo (A)">
        <Plus /> <span className="hidden sm:inline">Aggiungi nodo</span>
      </Button>
      <Button variant="ghost" size="sm" onClick={graph.autoLayout} disabled={!nodes.length} title="Disponi i nodi a livelli: la nuova disposizione si salva con Salva">
        <Network /> <span className="hidden sm:inline">Riordina</span>
      </Button>
      <Button
        variant="ghost"
        size="sm"
        onClick={() => id != null && void downloadExport(id, name).catch((e) => toast.error(`Esportazione fallita: ${errorText(e)}`))}
        disabled={id == null}
        title={id == null ? "Salva il flow per esportarlo" : dirty ? "Esporta la versione salvata (le modifiche non salvate restano fuori)" : "Scarica il workflow come playbook JSON"}
      >
        <Download /> <span className="hidden md:inline">Esporta</span>
      </Button>
      <Button variant="ghost" size="sm" onClick={() => setRevisions(true)} disabled={id == null} title="Versioni salvate del workflow">
        <History /> <span className="hidden md:inline">Versioni</span>
      </Button>
      {readOnly && <span className="text-[11px] text-muted-foreground">sola lettura</span>}
      <Button variant="outline" size="sm" onClick={run.save} disabled={!!busy || !nodes.length || !!readOnly} title={readOnly}>
        {busy === "save" ? <Loader2 className="animate-spin" /> : <Save />} Salva
      </Button>
      {lastStatus && busy !== "run" && (
        <button
          type="button"
          onClick={graph.showLastRun}
          className="hidden rounded-md focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none sm:inline-flex"
          aria-label={`Ultima esecuzione #${lastStatus.id}: apri l'esito`}
          title={`Ultima esecuzione #${lastStatus.id}`}
        >
          <RunStatusBadge status={lastStatus.status} />
        </button>
      )}
      <Button size="sm" onClick={run.run} disabled={!!busy || !nodes.length || !!readOnly} title={readOnly}>
        {busy === "run" ? <Loader2 className="animate-spin" /> : <Play />} Esegui
      </Button>
      <Button variant="ghost" size="icon" className="size-8 lg:hidden" onClick={() => setMobileSide(true)} aria-label="Pannello">
        <PanelRight />
      </Button>
    </div>
  );
}
