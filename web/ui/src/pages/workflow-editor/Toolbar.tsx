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
import { useT } from "@/lib/i18n";
import type { EditorState } from "./useEditorState";
import type { EditorView } from "./useEditorView";
import type { GraphActions } from "./useGraphActions";
import type { RunActions } from "./useRunActions";

export function Toolbar({ st, view, graph, run }: { st: EditorState; view: EditorView; graph: GraphActions; run: RunActions }) {
  const t = useT();
  const { nav, name, setName, touch, team, setTeam, readOnly, dirty, nodes, id, busy, setDrafting, setRevisions, setMobileSide } = st;
  const { incomplete, lastStatus } = view;
  return (
    <div className="flex flex-wrap items-center gap-2 border-b px-3 py-2">
      <Button variant="ghost" size="icon" className="size-8" onClick={() => nav("/workflows")} aria-label={t("ed.backToWorkflows")}>
        <ArrowLeft />
      </Button>
      <Input
        className="h-8 w-48 sm:w-64"
        placeholder={t("ed.flowNamePh")}
        value={name}
        onChange={(e) => {
          setName(e.target.value);
          touch(false);
        }}
        aria-label={t("ed.flowNameAria")}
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
          <span className="size-1.5 rounded-full bg-sev-medium" /> {t("ed.unsaved")}
        </span>
      )}
      {incomplete.length > 0 && (
        <Tooltip>
          <TooltipTrigger asChild>
            <span className="inline-flex items-center gap-1 rounded-md border border-sev-medium/40 bg-sev-medium/10 px-2 py-0.5 text-[11px] text-sev-medium">
              <AlertTriangle className="size-3" /> {t("ed.toConnect", { n: incomplete.length })}
            </span>
          </TooltipTrigger>
          <TooltipContent>{incomplete.map((n) => `${n.name}: ${n.missing.join(", ")}`).join(" · ")}</TooltipContent>
        </Tooltip>
      )}
      <div className="flex-1" />
      <Button size="sm" variant="ghost" onClick={() => setDrafting(true)} disabled={!!readOnly} title={readOnly ?? t("ed.describeTip")}>
        <Sparkles /> <span className="hidden sm:inline">{t("ed.describe")}</span>
      </Button>
      <Button size="sm" variant="secondary" onClick={graph.openAdd} title={t("ed.addNodeTip")}>
        <Plus /> <span className="hidden sm:inline">{t("ed.addNode")}</span>
      </Button>
      <Button variant="ghost" size="sm" onClick={graph.autoLayout} disabled={!nodes.length} title={t("ed.reorderTip")}>
        <Network /> <span className="hidden sm:inline">{t("ed.reorder")}</span>
      </Button>
      <Button
        variant="ghost"
        size="sm"
        onClick={() => id != null && void downloadExport(id, name).catch((e) => toast.error(t("ed.exportFailed", { err: errorText(e) })))}
        disabled={id == null}
        title={id == null ? t("ed.exportTipSave") : dirty ? t("ed.exportTipDirty") : t("ed.exportTip")}
      >
        <Download /> <span className="hidden md:inline">{t("ed.export")}</span>
      </Button>
      <Button variant="ghost" size="sm" onClick={() => setRevisions(true)} disabled={id == null} title={t("ed.versionsTip")}>
        <History /> <span className="hidden md:inline">{t("ed.versions")}</span>
      </Button>
      {readOnly && <span className="text-[11px] text-muted-foreground">{t("ed.readOnly")}</span>}
      <Button variant="outline" size="sm" onClick={run.save} disabled={!!busy || !nodes.length || !!readOnly} title={readOnly}>
        {busy === "save" ? <Loader2 className="animate-spin" /> : <Save />} {t("ed.save")}
      </Button>
      {lastStatus && busy !== "run" && (
        <button
          type="button"
          onClick={graph.showLastRun}
          className="hidden rounded-md focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none sm:inline-flex"
          aria-label={t("ed.lastRunOpen", { id: lastStatus.id })}
          title={t("ed.lastRun", { id: lastStatus.id })}
        >
          <RunStatusBadge status={lastStatus.status} />
        </button>
      )}
      <Button size="sm" onClick={run.run} disabled={!!busy || !nodes.length || !!readOnly} title={readOnly}>
        {busy === "run" ? <Loader2 className="animate-spin" /> : <Play />} {t("ed.run")}
      </Button>
      <Button variant="ghost" size="icon" className="size-8 lg:hidden" onClick={() => setMobileSide(true)} aria-label={t("ed.panel")}>
        <PanelRight />
      </Button>
    </div>
  );
}
