"use client";
import * as React from "react";
import Link from "next/link";
import { AlertTriangle, CheckCircle2, Copy, Server } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Status } from "@/components/status";
import { EventLog, type Ev } from "@/components/events";
import { PageTitle } from "@/components/shell";
import { api } from "@/lib/api";
import { fmtTime } from "@/lib/utils";

export function Overview({ initial, initialEvents, cmd, applied }: { initial: any; initialEvents: Ev[]; cmd: any; applied: boolean }) {
  const [st, setSt] = React.useState(initial);
  const [events, setEvents] = React.useState<Ev[]>(initialEvents);
  React.useEffect(() => {
    const t = setInterval(async () => {
      try {
        const s = await api("/ui/api/state");
        setSt(s);
        const last = events.length ? events[events.length - 1].id : 0;
        const more = await api<Ev[]>(`/ui/api/events?after=${last}`);
        if (more.length) setEvents((e) => [...e, ...more].slice(-2000));
      } catch {}
    }, 5000);
    return () => clearInterval(t);
  }, [events]);
  const hosts: Record<string, string> = Object.fromEntries(st.nodes.map((n: any) => [n.id, n.hostname]));
  const total = st.summary.reduce((a: number, s: any) => a + Math.max(s.planned, s.total), 0);
  const healthy = st.summary.reduce((a: number, s: any) => a + s.healthy, 0);
  const pct = total ? Math.round((healthy / total) * 100) : 0;
  return (
    <>
      <PageTitle title="Overview">Every node registers here, installs its roles, and reports its checks. The cluster is
        COMPLETE when every node and every integration passes.</PageTitle>
      {!applied ? (
        <Card className="mb-6 border-warning/50 bg-warning/5">
          <CardContent className="flex flex-wrap items-center gap-3 p-4">
            <AlertTriangle className="size-5 text-warning" />
            <span className="text-sm">The plan is not applied yet: nodes cannot register until every stage of the setup wizard is locked.</span>
            <Button asChild size="sm" className="ml-auto"><Link href="/setup">Open the setup wizard</Link></Button>
          </CardContent>
        </Card>
      ) : null}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card><CardHeader><CardDescription>Cluster state</CardDescription>
          <CardTitle className="flex items-center gap-2 text-xl"><Status value={st.state} /></CardTitle></CardHeader>
          <CardContent className="text-xs text-muted-foreground">{st.completed_at ? `completed ${fmtTime(st.completed_at)}` : st.missing.length ? `missing: ${st.missing.join(", ")}` : "in progress"}</CardContent></Card>
        <Card><CardHeader><CardDescription>Roles healthy</CardDescription><CardTitle className="text-xl">{healthy} / {total}</CardTitle></CardHeader>
          <CardContent><div className="h-2 rounded-full bg-muted"><div className="h-2 rounded-full bg-success transition-all" style={{ width: `${pct}%` }} /></div></CardContent></Card>
        <Card><CardHeader><CardDescription>Machines</CardDescription><CardTitle className="text-xl">{st.nodes.length}</CardTitle></CardHeader>
          <CardContent className="text-xs text-muted-foreground">{st.nodes.filter((n: any) => n.ok).length} pass every check</CardContent></Card>
        <Card><CardHeader><CardDescription>Integrations</CardDescription><CardTitle className="text-xl">
          {st.integrations.filter((i: any) => i.status === "verified" || i.status === "manual").length} / {st.integrations.length}</CardTitle></CardHeader>
          <CardContent className="text-xs text-muted-foreground">verified or documented</CardContent></Card>
      </div>

      <div className="mt-6 grid gap-6 xl:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        <Card>
          <CardHeader><CardTitle>Roles</CardTitle><CardDescription>Planned machines, registered, healthy.</CardDescription></CardHeader>
          <CardContent className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="text-left text-xs text-muted-foreground"><tr><th className="py-1">Role</th><th className="px-2">Planned</th><th className="px-2">Registered</th><th className="px-2">Healthy</th></tr></thead>
              <tbody>{st.summary.map((s: any) => (
                <tr key={s.role} className="border-t"><td className="py-1.5 pr-3"><span className="font-medium">{s.title.split(" (")[0]}</span>{s.title.includes(" (") ? <span className="block text-xs text-muted-foreground">{s.title.slice(s.title.indexOf(" (") + 2, -1)}</span> : null}</td><td className="px-2">{s.planned || "any"}</td><td className="px-2">{s.registered}</td>
                  <td className="px-2">{s.healthy === Math.max(s.planned, s.total) && s.healthy ? <CheckCircle2 className="inline size-4 text-success" /> : s.healthy}</td></tr>
              ))}</tbody>
            </table>
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle>Add a machine</CardTitle><CardDescription>Run on the node as root, or use Install nodes for SSH installs and per-tool scripts.</CardDescription></CardHeader>
          <CardContent className="space-y-2">
            <pre className="whitespace-pre-wrap break-all rounded-md bg-muted p-3 text-xs">{cmd.download_then_run}</pre>
            <Button size="sm" variant="outline" onClick={() => navigator.clipboard.writeText(cmd.download_then_run)}><Copy />Copy</Button>
          </CardContent>
        </Card>
      </div>

      <h2 className="mb-3 mt-8 text-lg font-semibold">Machines</h2>
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {st.nodes.length === 0 ? <p className="text-sm text-muted-foreground">No machine has registered yet.</p> : null}
        {st.nodes.map((n: any) => (
          <Card key={n.id}>
            <CardHeader className="flex-row items-start justify-between gap-2">
              <div><CardTitle className="flex items-center gap-2 text-base"><Server className="size-4" />{n.hostname}</CardTitle>
                <CardDescription>{n.ip} · {n.os || "?"}</CardDescription></div>
              {n.ok ? <Status value="healthy" /> : n.roles.some((r: any) => r.status === "failed") ? <Status value="failed" /> : <Status value="installing" />}
            </CardHeader>
            <CardContent className="space-y-2">
              {n.roles.map((r: any) => (
                <div key={r.role} className="rounded-md border p-2 text-sm">
                  <div className="flex items-center justify-between gap-2"><span className="font-medium">{r.name}</span><Status value={r.status} /></div>
                  <div className="mt-1 text-xs text-muted-foreground">{r.role}{r.step ? ` · ${r.step}` : ""} · {r.progress}%</div>
                  <div className="mt-1 h-1.5 rounded-full bg-muted"><div className="h-1.5 rounded-full bg-primary" style={{ width: `${r.progress}%` }} /></div>
                  {r.checks.filter((c: any) => !c.ok).slice(0, 4).map((c: any) => (
                    <div key={c.name} className="mt-1 text-xs text-destructive">failing: {c.name}</div>
                  ))}
                </div>
              ))}
              {n.ports.filter((p: any) => !p.ok).map((p: any) => <div key={p.port} className="text-xs text-destructive">port {p.port}: {p.detail}</div>)}
              {n.finalized_at ? <div className="text-xs text-success">finalized: no longer depends on the bootstrap server</div> : null}
            </CardContent>
          </Card>
        ))}
      </div>

      {st.integrations.length ? (<>
        <h2 className="mb-3 mt-8 text-lg font-semibold">Integrations</h2>
        <Card><CardContent className="divide-y p-0">
          {st.integrations.map((i: any) => (
            <div key={i.name} className="flex flex-col gap-1 p-4 sm:flex-row sm:items-center sm:justify-between">
              <div><div className="text-sm font-medium">{i.name}</div><div className="text-xs text-muted-foreground">{i.detail}</div></div>
              <Status value={i.status} />
            </div>))}
        </CardContent></Card></>) : null}

      <h2 className="mb-3 mt-8 text-lg font-semibold">Event log</h2>
      <EventLog events={events} hosts={hosts} />
    </>
  );
}
