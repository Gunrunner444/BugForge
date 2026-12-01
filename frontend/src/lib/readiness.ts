import { BASE_URL } from "./api";

type ToolName = "docker" | "forge" | "solc";

export interface Readiness {
  database: "available" | "unavailable";
  tools: Record<ToolName, boolean>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export async function checkReadiness(signal: AbortSignal): Promise<Readiness> {
  const response = await fetch(`${BASE_URL}/ready`, {
    signal, cache: "no-store", credentials: "omit", redirect: "error",
  }).catch(() => { throw new Error("Could not reach the readiness endpoint. Check the API address and backend process."); });
  if (response.status !== 200 && response.status !== 503) {
    throw new Error(`Readiness check returned HTTP ${response.status}. Check the backend version and service logs.`);
  }

  const body: unknown = await response.json().catch(() => null);
  const available = response.status === 200;
  const database = available ? "available" : "unavailable";
  if (!isRecord(body) || body.status !== (available ? "ready" : "unavailable") || body.database !== database || !isRecord(body.tools)) {
    throw new Error("Invalid readiness response from the backend.");
  }
  const { docker, forge, solc } = body.tools;
  if (typeof docker !== "boolean" || typeof forge !== "boolean" || typeof solc !== "boolean") {
    throw new Error("Invalid readiness response from the backend.");
  }
  return { database, tools: { docker, forge, solc } };
}
