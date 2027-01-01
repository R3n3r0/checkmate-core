import { StrictMode, lazy, Suspense } from "react";
import { createRoot } from "react-dom/client";
import { Route, RouterProvider, createBrowserRouter, createRoutesFromElements } from "react-router";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import "./index.css";
import { ThemeProvider } from "@/lib/theme";
import { I18nProvider } from "@/lib/i18n";
import { TooltipProvider } from "@/components/ui/tooltip";
import { Toaster } from "@/components/ui/sonner";
import { TokenDialogHost } from "@/components/TokenDialog";
import { AppShell } from "@/components/layout/AppShell";
import { ApiError } from "@/api/client";
import { probe } from "@/api/mode";
import Dashboard from "@/pages/Dashboard";
import Findings from "@/pages/Findings";
import Assets from "@/pages/Assets";
import HostAssets from "@/pages/HostAssets";
import Workflows from "@/pages/Workflows";
import Hub from "@/pages/Hub";
import Plugins from "@/pages/Plugins";
import Engagements from "@/pages/Engagements";
import Audit from "@/pages/Audit";
import Approvals from "@/pages/Approvals";
import ApproveLink from "@/pages/ApproveLink";
import Settings from "@/pages/Settings";
import NotFound from "@/pages/NotFound";
import RunPage from "@/pages/RunPage";
import RunCompare from "@/pages/RunCompare";

import { useT } from "@/lib/i18n";

// L'editor porta con sé React Flow: si carica solo quando serve.
const WorkflowEditor = lazy(() => import("@/pages/WorkflowEditor"));

function EditorFallback() {
  const t = useT();
  return <div className="p-6 text-sm text-muted-foreground">{t("shell.loadingEditor")}</div>;
}

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // Un 4xx non migliora riprovando; un errore di rete sì, una volta.
      retry: (n, e) => !(e instanceof ApiError && e.status < 500) && n < 1,
      refetchOnWindowFocus: false,
    },
  },
});

void probe();

// Router "data": serve a useBlocker, con cui l'editor chiede conferma prima
// di lasciare un flow con modifiche non salvate.
const router = createBrowserRouter(
  createRoutesFromElements(
    <>
      {/* I link firmati delle approvazioni si aprono senza login: fuori dalla console. */}
      <Route path="approve" element={<ApproveLink />} />
      <Route element={<AppShell />}>
        <Route index element={<Dashboard />} />
        <Route path="findings" element={<Findings />} />
        <Route path="hosts" element={<HostAssets />} />
        <Route path="inventory" element={<Assets />} />
        <Route path="workflows" element={<Workflows />} />
        <Route path="hub" element={<Hub />} />
        <Route
          path="workflows/:id"
          element={
            <Suspense fallback={<EditorFallback />}>
              <WorkflowEditor />
            </Suspense>
          }
        />
        <Route path="runs/compare" element={<RunCompare />} />
        <Route path="runs/:runId" element={<RunPage />} />
        <Route path="plugins" element={<Plugins />} />
        <Route path="engagements" element={<Engagements />} />
        <Route path="approvals" element={<Approvals />} />
        <Route path="audit" element={<Audit />} />
        <Route path="settings" element={<Settings />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </>,
  ),
);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ThemeProvider>
      <I18nProvider>
      <QueryClientProvider client={queryClient}>
        <TooltipProvider delayDuration={200}>
          <RouterProvider router={router} />
          <TokenDialogHost />
          <Toaster richColors closeButton />
        </TooltipProvider>
      </QueryClientProvider>
      </I18nProvider>
    </ThemeProvider>
  </StrictMode>,
);
