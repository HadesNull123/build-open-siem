"use client";
import * as React from "react";
import { cn, fmtTime } from "@/lib/utils";

export type Ev = { id: number; ts: number; level: string; message: string; node_id?: string; role?: string; step?: string };

const LEVEL: Record<string, string> = {
  error: "text-destructive", warn: "text-warning", ok: "text-success", info: "text-muted-foreground",
};

export function EventLog({ events, hosts }: { events: Ev[]; hosts: Record<string, string> }) {
  const [filter, setFilter] = React.useState("all");
  const shown = events.filter((e) => filter === "all" || e.level === filter).slice(-400).reverse();
  return (
    <div>
      <div className="mb-2 flex flex-wrap gap-1 text-xs">
        {["all", "error", "warn", "ok", "info"].map((l) => (
          <button key={l} onClick={() => setFilter(l)}
            className={cn("rounded-md border px-2 py-0.5", filter === l ? "bg-primary text-primary-foreground" : "bg-card")}>{l}</button>
        ))}
      </div>
      <div className="max-h-[420px] overflow-auto rounded-md border bg-muted/40 font-mono text-xs leading-relaxed">
        {shown.length === 0 ? <div className="p-3 text-muted-foreground">No events yet.</div> : null}
        {shown.map((e) => (
          <div key={e.id} className="grid grid-cols-[176px_52px_1fr] gap-2 border-b border-border/50 px-3 py-1 last:border-0 max-sm:grid-cols-1 max-sm:gap-0">
            <span className="whitespace-nowrap text-muted-foreground">{fmtTime(e.ts)}</span>
            <span className={cn("font-semibold uppercase", LEVEL[e.level])}>{e.level}</span>
            <span className="break-words">
              {e.node_id && hosts[e.node_id] ? <span className="text-primary">{hosts[e.node_id]} </span> : null}
              {e.role ? <span className="text-muted-foreground">[{e.role}{e.step ? `/${e.step}` : ""}] </span> : null}
              {e.message}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}
