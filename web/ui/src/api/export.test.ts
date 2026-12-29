import { describe, expect, it } from "vitest";
import { exportPath } from "./endpoints";

describe("exportPath", () => {
  const f = { status: "all" as const, severity: "high" as const, asset: "10.0.0.1", search: "ssh", page: 3, size: 25, workflow_id: "" as const };
  it("CSV sull'export dei finding, senza paginazione", () => {
    expect(exportPath(f, "csv")).toBe("/api/findings/export.csv?status=all&severity=high&asset=10.0.0.1&search=ssh");
  });
  it("report PDF e HTML con gli stessi filtri e il titolo", () => {
    expect(exportPath(f, "pdf")).toBe("/api/reports/findings.pdf?status=all&severity=high&asset=10.0.0.1&search=ssh");
    expect(exportPath(f, "html", " Q4 & più ")).toBe(
      "/api/reports/findings.html?status=all&severity=high&asset=10.0.0.1&search=ssh&title=Q4%20%26%20pi%C3%B9",
    );
  });
  it("senza filtri il titolo apre la query", () => {
    expect(exportPath({}, "pdf", "T")).toBe("/api/reports/findings.pdf?title=T");
    expect(exportPath({}, "csv", "T")).toBe("/api/findings/export.csv");
  });
  it("passa overdue=true solo quando il filtro «In ritardo» è attivo", () => {
    expect(exportPath({ overdue: true, status: "open" }, "csv")).toBe("/api/findings/export.csv?status=open&overdue=true");
    expect(exportPath({ overdue: false }, "pdf")).toBe("/api/reports/findings.pdf");
  });
});
