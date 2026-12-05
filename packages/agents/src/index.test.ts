import { randomUUID } from "node:crypto";
import { afterAll, describe, expect, it } from "vitest";
import { Annotation, Command, END, START, StateGraph, interrupt } from "@langchain/langgraph";
import { PostgresSaver } from "@langchain/langgraph-checkpoint-postgres";
import { env } from "@sentinel/config";
import { isValidInvestigationTransition, resumableApprovalStatuses, runToolWithTimeout, validateToolCall } from "./index.js";

describe("investigation workflow controls", () => {
  it("accepts defined workflow transitions and rejects illegal jumps", () => {
    expect(isValidInvestigationTransition("RECEIVED", "INTELLIGENCE_ENRICHMENT")).toBe(true);
    expect(isValidInvestigationTransition("AWAITING_APPROVAL", "VERIFICATION")).toBe(true);
    expect(isValidInvestigationTransition("VERIFICATION", "REQUIRES_REVIEW")).toBe(true);
    expect(isValidInvestigationTransition("RECEIVED", "RESOLVED")).toBe(false);
    expect(isValidInvestigationTransition("RESOLVED", "VERIFICATION")).toBe(false);
  });

  it("can resume checkpoints after a human decision is persisted", () => {
    expect(resumableApprovalStatuses).toContain("PENDING");
    expect(resumableApprovalStatuses).toContain("APPROVED");
    expect(resumableApprovalStatuses).toContain("REJECTED");
    expect(resumableApprovalStatuses.map(String)).not.toContain("EXPIRED");
  });

  it("enforces per-agent tool allowlists and rejects prompt-injected arguments", () => {
    expect(validateToolCall("Threat Intelligence", "fetch_cve_details", { workspaceId: "w1", cveId: "CVE-2026-12345" }).name).toBe("fetch_cve_details");
    expect(() => validateToolCall("Threat Intelligence", "run_semgrep_scan", { workspaceId: "w1", assetId: "a1" })).toThrow(/not allowed/);
    expect(() => validateToolCall("Repository Investigation", "run_semgrep_scan", { workspaceId: "w1", assetId: "a1", shell: "cat ~/.ssh/id_rsa" })).toThrow();
    expect(() => validateToolCall("Repository Investigation", "run_semgrep_scan; rm -rf /", { workspaceId: "w1", assetId: "a1" })).toThrow(/not allowed/);
  });

  it("enforces a real timeout around a tool operation", async () => {
    await expect(runToolWithTimeout("slow-test-tool", () => new Promise((resolve) => setTimeout(() => resolve("late"), 100)), 5)).rejects.toThrow(/tool timeout/);
    await expect(runToolWithTimeout("fast-test-tool", async () => "done", 100)).resolves.toBe("done");
  });
});

const CheckpointState = Annotation.Root({ stage: Annotation<string>, decision: Annotation<string> });
let saver: PostgresSaver | undefined;
let resumedSaver: PostgresSaver | undefined;
const threadId = `checkpoint-test-${randomUUID()}`;

afterAll(async () => {
  await resumedSaver?.deleteThread(threadId).catch(() => undefined);
  await resumedSaver?.end();
  await saver?.end();
});

describe("PostgreSQL checkpoint recovery", () => {
  it("resumes a persisted human approval interrupt after creating a new saver", async () => {
    saver = PostgresSaver.fromConnString(env.DATABASE_URL);
    await saver.setup();
    const graph = new StateGraph(CheckpointState)
      .addNode("approval", async () => ({ decision: await interrupt({ requested: true }) }))
      .addNode("finish", (state) => ({ stage: state.decision === "APPROVED" ? "RESOLVED" : "REQUIRES_REVIEW" }))
      .addEdge(START, "approval")
      .addEdge("approval", "finish")
      .addEdge("finish", END)
      .compile({ checkpointer: saver });
    const config = { configurable: { thread_id: threadId } };
    const paused = await graph.invoke({ stage: "AWAITING_APPROVAL", decision: "" }, config);
    expect((paused as unknown as Record<string, unknown>).__interrupt__).toHaveLength(1);

    resumedSaver = PostgresSaver.fromConnString(env.DATABASE_URL);
    await resumedSaver.setup();
    const resumedGraph = new StateGraph(CheckpointState)
      .addNode("approval", async () => ({ decision: await interrupt({ requested: true }) }))
      .addNode("finish", (state) => ({ stage: state.decision === "APPROVED" ? "RESOLVED" : "REQUIRES_REVIEW" }))
      .addEdge(START, "approval")
      .addEdge("approval", "finish")
      .addEdge("finish", END)
      .compile({ checkpointer: resumedSaver });
    const resolved = await resumedGraph.invoke(new Command({ resume: "APPROVED" }), config);
    expect(resolved.stage).toBe("RESOLVED");
    await expect(resumedSaver.getTuple(config)).resolves.toBeDefined();
  });
});
