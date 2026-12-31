// Ricerca globale (⌘K): pagine, workflow, plugin, asset e una ricerca libera
// nei finding.

import { useState } from "react";
import { useNavigate } from "react-router";
import { Moon, Plus, Puzzle, Search, Server, Workflow } from "lucide-react";
import { CommandDialog, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList, CommandSeparator } from "@/components/ui/command";
import { NAV } from "./nav";
import { useHosts, usePermissions, usePlugins, useWorkflows } from "@/hooks/api";
import { useTheme } from "@/lib/theme";
import { useT } from "@/lib/i18n";

export function CommandPalette({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const nav = useNavigate();
  const [q, setQ] = useState("");
  const { toggle } = useTheme();
  const t = useT();
  const wfs = useWorkflows();
  const plugins = usePlugins();
  const hosts = useHosts();
  const { write } = usePermissions();

  const go = (to: string) => {
    onOpenChange(false);
    setQ("");
    nav(to);
  };

  return (
    <CommandDialog open={open} onOpenChange={onOpenChange} title={t("cmd.title")} description={t("cmd.description")}>
      <CommandInput placeholder={t("shell.searchPlaceholder")} value={q} onValueChange={setQ} />
      <CommandList>
        <CommandEmpty>{t("cmd.empty")}</CommandEmpty>
        {q.trim() && (
          <CommandGroup heading={t("cmd.group.findings")}>
            <CommandItem value={`cerca-finding ${q}`} onSelect={() => go(`/findings?search=${encodeURIComponent(q.trim())}&status=all`)}>
              <Search /> {t("cmd.searchFindings", { q: q.trim() })}
            </CommandItem>
          </CommandGroup>
        )}
        <CommandGroup heading={t("cmd.group.pages")}>
          {NAV.map((n) => (
            <CommandItem key={n.to} value={`pagina ${t(n.label)}`} onSelect={() => go(n.to)}>
              <n.icon /> {t(n.label)}
            </CommandItem>
          ))}
        </CommandGroup>
        <CommandGroup heading={t("cmd.group.actions")}>
          {write && (
            <CommandItem value="nuovo workflow new workflow" onSelect={() => go("/workflows/new")}>
              <Plus /> {t("cmd.newWorkflow")}
            </CommandItem>
          )}
          <CommandItem
            value="cambia tema chiaro scuro toggle theme"
            onSelect={() => {
              toggle();
              onOpenChange(false);
            }}
          >
            <Moon /> {t("cmd.toggleTheme")}
          </CommandItem>
        </CommandGroup>
        <CommandSeparator />
        {!!wfs.data?.length && (
          <CommandGroup heading={t("cmd.group.workflows")}>
            {wfs.data.map((w) => (
              <CommandItem key={w.id} value={`workflow ${w.name} ${w.id}`} onSelect={() => go(`/workflows/${w.id}`)}>
                <Workflow /> {w.name}
                <span className="ml-auto text-xs text-muted-foreground">{t("cmd.nodes", { n: w.node_count })}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}
        {!!plugins.data?.length && (
          <CommandGroup heading={t("cmd.group.plugins")}>
            {plugins.data.map((p) => (
              <CommandItem key={p.id} value={`plugin ${p.id} ${p.manifest?.category ?? ""}`} onSelect={() => go(`/plugins?p=${encodeURIComponent(p.id)}`)}>
                <Puzzle /> {p.manifest?.name ?? p.name}
                <span className="ml-auto text-xs text-muted-foreground">{p.runtime}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}
        {!!hosts.data?.length && (
          <CommandGroup heading={t("cmd.group.assets")}>
            {hosts.data.slice(0, 50).map((h) => (
              <CommandItem key={h.id} value={`host ${h.ip} ${h.alias}`} onSelect={() => go(`/findings?asset=${encodeURIComponent(h.ip)}&status=all`)}>
                <Server /> {h.alias}
                <span className="ml-auto font-mono text-xs text-muted-foreground">{h.ip}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}
      </CommandList>
    </CommandDialog>
  );
}
