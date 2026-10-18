import { describe, expect, it } from "vitest";
import { planHrisImport, planHrisTable } from "../src/hris";
import { normalise } from "../src/connectors";

const now = "2026-10-18T09:00:00Z";

describe("HR system import", () => {
  it("reads joiners, movers and leavers from an event column and keeps only references and dates", () => {
    const csv = [
      "Employee ID,Full Name,Event,Effective Date,Manager ID,Job Title,Salary",
      "E-100,Ada Lovelace,Hire,2026-11-02,M-1,Finance Analyst,52000",
      "E-101,Bob Ray,Transfer,20/10/2026,M-2,Senior Analyst,60000",
      "E-102,Cy Tan,Termination,2026-10-25,M-3,,",
      "E-103,Di Fox,Promotion note,2026-10-25,M-3,,",
      "E-104,Ed Poe,Hire,2025-01-01,M-3,Clerk,",
      "E-105,Fi Lee,Hire,not a date,M-3,Clerk,",
      ",No Ref,Hire,2026-11-01,M-3,Clerk,",
    ].join("\n");
    const plan = planHrisImport(csv, now);
    expect(plan.candidates.map((c) => [c.kind, c.employee_ref])).toEqual([
      ["joiner-onboarding", "E-100"],
      ["mover-transfer", "E-101"],
      ["leaver-offboarding", "E-102"],
      ["mover-transfer", "E-103"],
    ]);
    expect(plan.candidates[0].facts).toEqual({ employee_ref: "E-100", start_date: "2026-11-02", manager_ref: "M-1", access_profile: "finance-analyst" });
    expect(plan.candidates[1].facts).toMatchObject({ effective_date: "2026-10-20", new_manager_ref: "M-2", new_access_profile: "senior-analyst" });
    expect(JSON.stringify(plan)).not.toMatch(/Lovelace|52000|60000/);
    expect(plan.skipped.map((s) => s.row)).toEqual([6, 7, 8]);
  });
  it("infers events from start and termination date columns", () => {
    const plan = planHrisImport("Worker ID,Start Date,Termination Date\nW1,2026-10-20,\nW2,2020-01-01,2026-10-30\n", now);
    expect(plan.candidates.map((c) => c.kind)).toEqual(["joiner-onboarding", "leaver-offboarding"]);
  });
  it("explains an unusable file", () => {
    expect(planHrisImport("Name,Team\nA,B\n", now).skipped[0].reason).toMatch(/employee reference/i);
    expect(planHrisImport("Employee ID,Team\nA,B\n", now).skipped[0].reason).toMatch(/event column/i);
  });
  it("reads SAP SuccessFactors OData, Sage HR and Salesforce payloads into the same cases", () => {
    const ms = (d: string) => `/Date(${Date.parse(d)})/`;
    const sap = normalise("sap-successfactors", { d: { results: [
      { userId: "S1", startDate: ms("2026-10-27"), eventReason: "HIRE", managerId: "M1", jobCode: "FIN-ANL" },
      { userId: "S2", startDate: ms("2026-10-20"), eventReason: "TRN", managerId: "M2", jobCode: "FIN-LEAD" },
      { userId: "S3", startDate: ms("2024-01-01"), endDate: ms("2026-10-31"), managerId: "M3" },
    ] } });
    expect(planHrisTable(sap.table, now).candidates.map((c) => [c.kind, c.employee_ref, c.date])).toEqual([["joiner-onboarding", "S1", "2026-10-27"], ["mover-transfer", "S2", "2026-10-20"], ["leaver-offboarding", "S3", "2026-10-31"]]);
    const sage = normalise("sage-hr", { data: [{ id: 7, employment_start_date: "2026-11-01", reports_to_employee_id: 3, position: "Analyst" }, { id: 8, termination_date: "2026-10-22" }] });
    expect(planHrisTable(sage.table, now).candidates.map((c) => [c.kind, c.employee_ref])).toEqual([["joiner-onboarding", "7"], ["leaver-offboarding", "8"]]);
    const sf = normalise("salesforce", { records: [{ Id: "005A", EmployeeNumber: "E9", IsActive: true, CreatedDate: "2026-10-19T08:00:00.000+0000", ManagerId: "005B", Title: "AE" }, { Id: "005C", IsActive: false, LastModifiedDate: "2026-10-21T08:00:00.000+0000" }] });
    expect(planHrisTable(sf.table, now).candidates.map((c) => [c.kind, c.employee_ref])).toEqual([["joiner-onboarding", "E9"], ["leaver-offboarding", "005C"]]);
    expect(sf.notes[0]).toMatch(/movers/);
    expect(normalise("sage-hr", { data: [{ pid: "Z", employment_start_date: "2026-11-01" }] }, { id: "pid" }).table.rows[0][0]).toBe("Z");
  });
});
