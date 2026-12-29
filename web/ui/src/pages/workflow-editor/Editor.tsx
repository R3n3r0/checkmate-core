// L'editor vero e proprio: monta gli hook (stato, vista, azioni sul grafo,
// esecuzioni) e compone barra, canvas e dialog.

import type { Plugin, Workflow } from "@/api/types";
import { useEditorState } from "./useEditorState";
import { useEditorView } from "./useEditorView";
import { useGraphActions } from "./useGraphActions";
import { useRunActions } from "./useRunActions";
import { Toolbar } from "./Toolbar";
import { Canvas } from "./Canvas";
import { EditorDialogs } from "./EditorDialogs";

export function Editor({
  wfId,
  initial,
  plugins,
  onCreated,
}: {
  wfId: number | null;
  initial: Workflow | null;
  plugins: Plugin[];
  onCreated: (id: number) => void;
}) {
  const st = useEditorState(wfId, initial, plugins);
  const view = useEditorView(st);
  const graph = useGraphActions(st, view);
  const run = useRunActions(st, onCreated);

  return (
    <div className="flex h-full flex-col">
      <Toolbar st={st} view={view} graph={graph} run={run} />
      <Canvas st={st} view={view} graph={graph} run={run} />
      <EditorDialogs st={st} view={view} graph={graph} run={run} />
    </div>
  );
}
