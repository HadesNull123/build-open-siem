"use client";
import * as React from "react";
import { Download } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Status } from "@/components/status";
import { PageTitle } from "@/components/shell";
import { api } from "@/lib/api";

// Same layout as the SVG in the report (computed by the server); drawn here with React, no chart library.
const COLORS: Record<string, string> = { healthy: "var(--success)", installed: "var(--primary)", installing: "var(--warning)",
  registered: "var(--warning)", unhealthy: "var(--destructive)", failed: "var(--destructive)", planned: "var(--muted-foreground)",
  existing: "oklch(0.55 0.2 300)", external: "var(--muted-foreground)" };
const EDGE: Record<string, string> = { log: "oklch(0.55 0.2 264)", agent: "oklch(0.6 0.12 210)", query: "var(--muted-foreground)",
  archive: "oklch(0.55 0.2 300)", integration: "oklch(0.65 0.18 50)", monitor: "var(--success)" };

function path(a: any, b: any) {
  let x1, y1, x2, y2;
  if (b.x > a.x + a.w) [x1, y1, x2, y2] = [a.x + a.w, a.y + a.h / 2, b.x, b.y + b.h / 2];
  else if (a.x > b.x + b.w) [x1, y1, x2, y2] = [a.x, a.y + a.h / 2, b.x + b.w, b.y + b.h / 2];
  else if (b.y > a.y) [x1, y1, x2, y2] = [a.x + a.w / 2, a.y + a.h, b.x + b.w / 2, b.y];
  else [x1, y1, x2, y2] = [a.x + a.w / 2, a.y, b.x + b.w / 2, b.y + b.h];
  const mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
  const d = Math.abs(x2 - x1) > Math.abs(y2 - y1) ? `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}` : `M${x1},${y1} C${x1},${my} ${x2},${my} ${x2},${y2}`;
  return { d, mx, my };
}

export function TopologyMap({ initial }: { initial: any }) {
  const [t, setT] = React.useState(initial);
  const [sel, setSel] = React.useState<any>(null);
  const [hover, setHover] = React.useState<string | null>(null);
  React.useEffect(() => { const i = setInterval(async () => { try { setT(await api("/ui/api/topology")); } catch {} }, 10000); return () => clearInterval(i); }, []);
  const pos = Object.fromEntries(t.boxes.map((b: any) => [b.id, b]));
  const labels: [number, number][] = [];
  return (
    <>
      <PageTitle title="Topology map">What is installed, how it connects, and how healthy it is. Click a box for its machines. The same map is in the report and the handover package.</PageTitle>
      <div className="mb-3 flex flex-wrap items-center gap-3 text-xs">
        {Object.entries({ healthy: "healthy", installing: "installing", failed: "failing", planned: "planned", existing: "your existing one" }).map(([k, v]) => (
          <span key={k} className="flex items-center gap-1"><span className="size-3 rounded-full" style={{ background: COLORS[k] }} />{v}</span>))}
        <Button asChild size="sm" variant="outline" className="ml-auto"><a href="/ui/api/topology.svg" download><Download />SVG</a></Button>
      </div>
      <div className="grid gap-4">
        <Card className="overflow-auto p-2">
          <svg viewBox={`0 0 ${t.width} ${t.height}`} width="100%" style={{ minWidth: Math.min(t.width, 1100) }} className="h-auto font-sans text-[12px]">
            <defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M0,0 L10,5 L0,10 z" fill="context-stroke" /></marker></defs>
            {t.edges.map((e: any, i: number) => {
              const a = pos[e.from], b = pos[e.to]; const p = path(a, b);
              // move a label down while it would sit on top of an earlier one
              while (labels.some(([x, y]) => Math.abs(x - p.mx) < 70 && Math.abs(y - p.my) < 12)) p.my += 13;
              labels.push([p.mx, p.my]);
              const dim = hover && hover !== e.from && hover !== e.to;
              return (
                <g key={i} opacity={dim ? 0.15 : 1}>
                  <path d={p.d} fill="none" stroke={EDGE[e.kind]} strokeWidth={1.6} strokeDasharray={["integration", "monitor", "query"].includes(e.kind) ? "5 4" : undefined} markerEnd="url(#a)" />
                </g>);
            })}
            {t.boxes.map((b: any) => (
              <g key={b.id} className="cursor-pointer" onClick={() => setSel(b)} onMouseEnter={() => setHover(b.id)} onMouseLeave={() => setHover(null)}>
                <rect x={b.x} y={b.y} width={b.w} height={b.h} rx={10} fill="var(--card)" stroke={COLORS[b.status] || COLORS.planned} strokeWidth={sel?.id === b.id ? 3 : 2} />
                <rect x={b.x} y={b.y} width={6} height={b.h} rx={3} fill={COLORS[b.status] || COLORS.planned} />
                <text x={b.x + 14} y={b.y + 20} fontWeight={600} fill="var(--foreground)">{b.label.slice(0, 28)}</text>
                <text x={b.x + 14} y={b.y + 37} fontSize={11} fill={COLORS[b.status] || COLORS.planned}>
                  {b.kind === "role" ? (b.planned ? `${b.instances.length}/${b.planned} machines, ${b.status}` : `${b.instances.length} hosts`) : b.status}</text>
                {b.instances.slice(0, 3).map((i: any, k: number) => (
                  <g key={i.name}><circle cx={b.x + 18} cy={b.y + 54 + k * 14} r={4} fill={COLORS[i.status] || COLORS.planned} />
                    <text x={b.x + 27} y={b.y + 58 + k * 14} fontSize={10} fill="var(--muted-foreground)">{i.name} {i.ip}</text></g>))}
                {b.instances.length > 3 ? <text x={b.x + 27} y={b.y + 100} fontSize={10} fill="var(--muted-foreground)">+{b.instances.length - 3} more</text> : null}
              </g>))}
            {t.edges.map((e: any, i: number) => {
              const dim = hover && hover !== e.from && hover !== e.to;
              return <text key={"l" + i} x={labels[i][0]} y={labels[i][1] - 4} textAnchor="middle" fontSize={10} fill={EDGE[e.kind]}
                opacity={dim ? 0.15 : 1} stroke="var(--card)" strokeWidth={3} paintOrder="stroke">{e.label}</text>;
            })}
          </svg>
          {t.host_side.length ? <p className="px-3 pb-2 text-xs text-muted-foreground">On monitored hosts: {t.host_side.join(", ")}</p> : null}
        </Card>
        <Card className="h-fit max-w-3xl">
          <CardHeader><CardTitle className="text-base">{sel ? sel.label : "Select a box"}</CardTitle>
            <CardDescription>{sel ? sel.desc : "Its machines, health and connections appear here."}</CardDescription></CardHeader>
          {sel ? (
            <CardContent className="space-y-3 text-sm">
              <div className="flex items-center gap-2"><Status value={sel.status} />{sel.planned ? <span className="text-xs text-muted-foreground">{sel.planned} planned</span> : null}</div>
              {sel.instances.map((i: any) => (
                <div key={i.name} className="flex items-center justify-between rounded border px-2 py-1"><span>{i.name} <span className="text-xs text-muted-foreground">{i.host} {i.ip}</span></span><Status value={i.status} /></div>))}
              <div className="space-y-1 text-xs">
                {t.edges.filter((e: any) => e.from === sel.id || e.to === sel.id).map((e: any, k: number) => (
                  <div key={k}>{e.from === sel.id ? "to" : "from"} <b>{pos[e.from === sel.id ? e.to : e.from].label}</b>: {e.label}</div>))}
              </div>
            </CardContent>) : null}
        </Card>
      </div>
    </>
  );
}
