"use client";
import * as React from "react";
import { Badge } from "@/components/ui/badge";

// Grouped tool picker: full name and one-line description of each tool, by category
export function RolePicker({ opts, value, onChange, onlyPlanned = true }: { opts: any; value: string[]; onChange: (v: string[]) => void; onlyPlanned?: boolean }) {
  const roles = opts.roles.filter((r: any) => !onlyPlanned || r.planned > 0 || r.open);
  return (
    <div className="space-y-3">
      {opts.categories.map((c: any) => {
        const rs = roles.filter((r: any) => r.group === c.id);
        if (!rs.length) return null;
        return (
          <div key={c.id}>
            <div className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">{c.title}</div>
            <div className="grid gap-2 sm:grid-cols-2">
              {rs.map((r: any) => (
                <label key={r.id} className="flex cursor-pointer gap-2 rounded-md border p-2 text-sm hover:bg-accent/40">
                  <input type="checkbox" className="mt-0.5 size-4" checked={value.includes(r.id)}
                    onChange={(e) => onChange(e.target.checked ? [...value, r.id] : value.filter((x) => x !== r.id))} />
                  <span className="min-w-0"><span className="font-medium">{r.label}</span>
                    {r.planned ? <Badge variant="secondary" className="ml-1">{r.planned} planned</Badge> : r.open ? <Badge variant="outline" className="ml-1">any host</Badge> : null}
                    <span className="block text-xs text-muted-foreground">{r.desc}</span></span>
                </label>))}
            </div>
          </div>);
      })}
    </div>
  );
}
