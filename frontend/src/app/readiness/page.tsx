"use client";

import { useEffect, useState } from "react";
import { checkReadiness, type Readiness } from "@/lib/readiness";

type State =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "result"; data: Readiness };

export default function ReadinessPage() {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    let current = true;
    const timeout = setTimeout(() => {
      current = false;
      controller.abort();
      setState({ kind: "error", message: "Readiness check timed out. Check the backend process and database connection." });
    }, 10_000);
    checkReadiness(controller.signal)
      .then((data) => { if (current) setState({ kind: "result", data }); })
      .catch((error: unknown) => {
        if (current) setState({ kind: "error", message: error instanceof Error ? error.message : "Readiness check failed." });
      })
      .finally(() => clearTimeout(timeout));
    return () => { current = false; clearTimeout(timeout); controller.abort(); };
  }, [revision]);

  function refresh() {
    setState({ kind: "loading" });
    setRevision((value) => value + 1);
  }

  return (
    <section className="mx-auto max-w-2xl space-y-6">
      <div className="flex items-center justify-between gap-4">
        <h1 className="text-2xl font-bold">System readiness</h1>
        <button type="button" onClick={refresh} disabled={state.kind === "loading"}
          className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm disabled:opacity-50">
          Refresh
        </button>
      </div>
      {state.kind === "loading" && <p role="status">Checking the backend…</p>}
      {state.kind === "error" && <p role="alert" className="text-red-800">{state.message}</p>}
      {state.kind === "result" && (
        <>
          <div className="rounded-lg border bg-white p-5" role="status">
            <h2 className="font-semibold">
              {state.data.database === "available" ? "Database connection verified" : "Database unavailable"}
            </h2>
            {state.data.database === "unavailable" && (
              <p className="mt-1 text-sm">Check the database service and the backend database connection settings.</p>
            )}
          </div>
          <div className="rounded-lg border bg-white p-5">
            <h2 className="font-semibold">Optional tools</h2>
            <p className="mt-1 mb-3 text-sm text-slate-600">
              The backend checks its executable search path. Container isolation and tool execution require separate validation.
            </p>
            <dl className="divide-y">
              {Object.entries(state.data.tools).map(([name, found]) => (
                <div key={name} className="flex justify-between gap-3 py-2">
                  <dt className="font-mono">{name}</dt>
                  <dd>{found ? "Found on PATH" : "Missing from PATH"}</dd>
                </div>
              ))}
            </dl>
          </div>
        </>
      )}
    </section>
  );
}
