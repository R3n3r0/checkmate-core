import { Boxes, Crosshair, FileClock, Hourglass, LayoutDashboard, Puzzle, Server, Settings, ShieldAlert, Store, Tags, Workflow } from "lucide-react";

// Le voci portano chiavi i18n (label, group): la shell le traduce con t().
export const NAV = [
  { to: "/", label: "nav.dashboard", icon: LayoutDashboard, group: "nav.group.monitoring" },
  { to: "/findings", label: "nav.findings", icon: ShieldAlert, group: "nav.group.monitoring" },
  { to: "/hosts", label: "nav.assets", icon: Tags, group: "nav.group.monitoring" },
  { to: "/inventory", label: "nav.inventory", icon: Server, group: "nav.group.monitoring" },
  { to: "/workflows", label: "nav.workflows", icon: Workflow, group: "nav.group.automation" },
  { to: "/hub", label: "nav.hub", icon: Store, group: "nav.group.automation" },
  { to: "/plugins", label: "nav.plugins", icon: Puzzle, group: "nav.group.automation" },
  { to: "/engagements", label: "nav.engagements", icon: Crosshair, group: "nav.group.automation" },
  { to: "/approvals", label: "nav.approvals", icon: Hourglass, group: "nav.group.automation" },
  { to: "/audit", label: "nav.audit", icon: FileClock, group: "nav.group.system" },
  { to: "/settings", label: "nav.settings", icon: Settings, group: "nav.group.system" },
] as const;

export const BrandIcon = Boxes;
