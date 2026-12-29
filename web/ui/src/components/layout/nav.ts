import { Boxes, Crosshair, FileClock, Hourglass, LayoutDashboard, Puzzle, Server, Settings, ShieldAlert, Tags, Workflow } from "lucide-react";

export const NAV = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, group: "Monitoraggio" },
  { to: "/findings", label: "Finding", icon: ShieldAlert, group: "Monitoraggio" },
  { to: "/hosts", label: "Asset", icon: Tags, group: "Monitoraggio" },
  { to: "/inventory", label: "Inventario", icon: Server, group: "Monitoraggio" },
  { to: "/workflows", label: "Workflow", icon: Workflow, group: "Automazione" },
  { to: "/plugins", label: "Plugin", icon: Puzzle, group: "Automazione" },
  { to: "/engagements", label: "Ingaggi", icon: Crosshair, group: "Automazione" },
  { to: "/approvals", label: "Approvazioni", icon: Hourglass, group: "Automazione" },
  { to: "/audit", label: "Audit", icon: FileClock, group: "Sistema" },
  { to: "/settings", label: "Impostazioni", icon: Settings, group: "Sistema" },
] as const;

export const BrandIcon = Boxes;
