// Inventario: host, servizi e porte abilitate, sulle API CRUD esistenti
// (/api/hosts, /api/services, /api/port-enables).

import { useState } from "react";
import { Plus, Search } from "lucide-react";
import { PageHeader } from "@/components/layout/AppShell";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { usePermissions } from "@/hooks/api";
import { useT } from "@/lib/i18n";
import { HostDialog, HostsTab } from "./assets/hosts";
import { ServiceDialog, ServicesTab } from "./assets/services";
import { PortDialog, PortsTab } from "./assets/ports";

export default function Assets() {
  const t = useT();
  const [tab, setTab] = useState("hosts");
  const [filter, setFilter] = useState("");
  const [creating, setCreating] = useState(false);
  const { write } = usePermissions();
  const f = filter.trim().toLowerCase();
  return (
    <>
      <PageHeader title={t("nav.inventory")} description={t("asset.subtitle")} />
      <Tabs value={tab} onValueChange={setTab}>
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <TabsList>
            <TabsTrigger value="hosts">{t("asset.tab.hosts")}</TabsTrigger>
            <TabsTrigger value="services">{t("asset.tab.services")}</TabsTrigger>
            <TabsTrigger value="ports">{t("asset.tab.ports")}</TabsTrigger>
          </TabsList>
          <div className="relative ml-auto w-full sm:w-64">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input className="pl-8" placeholder={t("asset.filterPh")} value={filter} onChange={(e) => setFilter(e.target.value)} />
          </div>
          {write && (
            <Button size="sm" onClick={() => setCreating(true)}>
              <Plus /> {tab === "hosts" ? t("asset.newHost") : tab === "services" ? t("asset.newService") : t("asset.newPort")}
            </Button>
          )}
        </div>
        <Card className="gap-0 overflow-hidden p-0">
          <TabsContent value="hosts">
            <HostsTab filter={f} />
          </TabsContent>
          <TabsContent value="services">
            <ServicesTab filter={f} />
          </TabsContent>
          <TabsContent value="ports">
            <PortsTab filter={f} />
          </TabsContent>
        </Card>
      </Tabs>
      {creating && tab === "hosts" && <HostDialog open onOpenChange={setCreating} />}
      {creating && tab === "services" && <ServiceDialog open onOpenChange={setCreating} />}
      {creating && tab === "ports" && <PortDialog open onOpenChange={setCreating} />}
    </>
  );
}
