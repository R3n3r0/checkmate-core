// Installazione di un plugin: upload di un binario (.so o eseguibile) oppure
// clone+compilazione da repository. Con ADMIN_TOKEN impostato sul server le
// POST rispondono 401 al token operativo: il dialog del token mostra il
// messaggio del server e si riprova.

import { useState } from "react";
import { GitBranch, Loader2, Upload } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useApiMutation } from "@/hooks/api";
import * as ep from "@/api/endpoints";

export function InstallDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [runtime, setRuntime] = useState<"so" | "subprocess">("subprocess");
  const [trust, setTrust] = useState<"trusted" | "untrusted">("untrusted");
  const [signature, setSignature] = useState("");
  const [rootfs, setRootfs] = useState("");
  const [repo, setRepo] = useState("");
  const [refKind, setRefKind] = useState<"tag" | "branch">("tag");
  const [ref, setRef] = useState("");
  const [subPath, setSubPath] = useState("");

  const done = (r: { EntryID: string }) => `Installato: ${r.EntryID}`;
  const upload = useApiMutation(
    () => ep.installPlugin({ file: file!, runtime, trust, signature: signature.trim() || undefined, rootfs: rootfs.trim() || undefined }),
    { invalidate: ["plugins", "dashboard"], success: done },
  );
  const fromRepo = useApiMutation(
    () => ep.installPluginFromRepo({ repo_url: repo.trim(), [refKind]: ref.trim(), sub_path: subPath.trim() || undefined, rootfs: rootfs.trim() || undefined }),
    { invalidate: ["plugins", "dashboard"], success: done },
  );
  const repoOk = /^https:\/\/[^\s/]+\/\S+/.test(repo.trim());
  // Un .so gira in-process: il server lo accetta solo come fidato.
  const soUntrusted = runtime === "so" && trust !== "trusted";

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Installa un plugin</DialogTitle>
          <DialogDescription>Con ADMIN_TOKEN impostato sul server serve il token di amministrazione: verrà chiesto se necessario.</DialogDescription>
        </DialogHeader>
        <Tabs defaultValue="upload">
          <TabsList className="grid w-full grid-cols-2">
            <TabsTrigger value="upload">
              <Upload /> Carica binario
            </TabsTrigger>
            <TabsTrigger value="repo">
              <GitBranch /> Da repository
            </TabsTrigger>
          </TabsList>
          <TabsContent value="upload">
            <form
              className="space-y-3 pt-2"
              onSubmit={(e) => {
                e.preventDefault();
                upload.mutate(undefined, { onSuccess: () => onOpenChange(false) });
              }}
            >
              <div className="space-y-1.5">
                <Label className="text-xs">Binario (.so o eseguibile)</Label>
                <Input type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label className="text-xs">Runtime</Label>
                  <Select value={runtime} onValueChange={(v) => setRuntime(v as "so" | "subprocess")}>
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="subprocess">subprocess (isolato)</SelectItem>
                      <SelectItem value="so">so (in-process)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label className="text-xs">Fiducia</Label>
                  <Select value={trust} onValueChange={(v) => setTrust(v as "trusted" | "untrusted")}>
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="untrusted">untrusted</SelectItem>
                      <SelectItem value="trusted">trusted</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              {soUntrusted && <p className="text-xs text-sev-medium">Un plugin .so gira dentro il server: è ammesso solo come trusted.</p>}
              <div className="space-y-1.5">
                <Label className="text-xs">Firma ed25519 (base64, opzionale)</Label>
                <Input className="font-mono text-xs" value={signature} onChange={(e) => setSignature(e.target.value)} />
              </div>
              <div className="space-y-1.5">
                <Label className="text-xs">rootfs (opzionale)</Label>
                <Input value={rootfs} onChange={(e) => setRootfs(e.target.value)} placeholder="directory sotto PLUGIN_DEPS_DIR" />
              </div>
              <DialogFooter>
                <Button type="submit" disabled={!file || soUntrusted || upload.isPending}>
                  {upload.isPending && <Loader2 className="animate-spin" />} Installa
                </Button>
              </DialogFooter>
            </form>
          </TabsContent>
          <TabsContent value="repo">
            <form
              className="space-y-3 pt-2"
              onSubmit={(e) => {
                e.preventDefault();
                fromRepo.mutate(undefined, { onSuccess: () => onOpenChange(false) });
              }}
            >
              <p className="text-xs text-muted-foreground">
                Il sorgente viene clonato e compilato sul server; il plugin gira sempre isolato come subprocess, non fidato. Se dichiara dipendenze di sistema indica il rootfs che le contiene (
                <code>scripts/plugin-rootfs.sh</code>).
              </p>
              <div className="space-y-1.5">
                <Label className="text-xs">URL del repository (https)</Label>
                <Input value={repo} aria-invalid={!!repo && !repoOk} onChange={(e) => setRepo(e.target.value)} placeholder="https://github.com/org/plugin" />
                {!!repo && !repoOk && <p className="text-xs text-sev-critical">Sono ammessi solo URL https.</p>}
              </div>
              <div className="grid grid-cols-[110px_1fr] gap-3">
                <Select value={refKind} onValueChange={(v) => setRefKind(v as "tag" | "branch")}>
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="tag">tag</SelectItem>
                    <SelectItem value="branch">branch</SelectItem>
                  </SelectContent>
                </Select>
                <Input value={ref} onChange={(e) => setRef(e.target.value)} placeholder={refKind === "tag" ? "es. v1.0.0" : "es. main"} />
              </div>
              <Input value={subPath} onChange={(e) => setSubPath(e.target.value)} placeholder="sub_path (opzionale, es. cmd/plugin)" />
              <Input value={rootfs} onChange={(e) => setRootfs(e.target.value)} placeholder="rootfs (opzionale)" />
              <DialogFooter>
                <Button type="submit" disabled={!repoOk || !ref.trim() || fromRepo.isPending}>
                  {fromRepo.isPending && <Loader2 className="animate-spin" />} {fromRepo.isPending ? "Compilazione…" : "Installa"}
                </Button>
              </DialogFooter>
            </form>
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  );
}
