"use client";
import * as React from "react";
import { Download, KeyRound, Play, Plus, RotateCcw, ShieldAlert, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label, Select, Textarea } from "@/components/ui/input";
import { Confirm } from "@/components/confirm";
import { Status } from "@/components/status";
import { RolePicker } from "@/components/role-picker";
import { PageTitle } from "@/components/shell";
import { api } from "@/lib/api";
import { cn, fmtTime } from "@/lib/utils";

type Row = { host: string; port: number; user: string; roles: string[]; auth: "password" | "key"; password: string;
  private_key: string; passphrase: string; sudo_password: string; fp?: any };
const empty = (): Row => ({ host: "", port: 22, user: "ubuntu", roles: [], auth: "password", password: "", private_key: "", passphrase: "", sudo_password: "" });

export function Installer({ opts, isAdmin, applied, initialJobs }: any) {
  const [tab, setTab] = React.useState<"ssh" | "script">(isAdmin ? "ssh" : "script");
  return (
    <>
      <PageTitle title="Install nodes">Install the planned roles over SSH from this server, or download a script per tool and run it on the machine yourself.</PageTitle>
      {!applied ? <div className="mb-4 rounded-md border border-warning/50 bg-warning/5 p-3 text-sm">Apply the plan in the setup wizard first: nodes cannot register before that.</div> : null}
      <div className="mb-4 inline-flex rounded-lg border bg-card p-1">
        {isAdmin ? <button onClick={() => setTab("ssh")} className={cn("rounded-md px-3 py-1.5 text-sm", tab === "ssh" && "bg-primary text-primary-foreground")}>Over SSH</button> : null}
        <button onClick={() => setTab("script")} className={cn("rounded-md px-3 py-1.5 text-sm", tab === "script" && "bg-primary text-primary-foreground")}>Export scripts</button>
      </div>
      {tab === "ssh" && isAdmin ? <Remote opts={opts} initialJobs={initialJobs} /> : <Export opts={opts} isAdmin={isAdmin} />}
    </>
  );
}

function Remote({ opts, initialJobs }: any) {
  const [rows, setRows] = React.useState<Row[]>([empty()]);
  const [o, setO] = React.useState({ harden: "yes", cis_level: 1, versions: "pinned", concurrency: 0, firewall: "no", admin_cidr: "" });
  const [err, setErr] = React.useState("");
  const [trust, setTrust] = React.useState<null | { i: number; k: any }>(null);
  const [start, setStart] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [jobs, setJobs] = React.useState<any[]>(initialJobs);
  const [jobId, setJobId] = React.useState<string | null>(initialJobs[0]?.id || null);
  const set = (i: number, p: Partial<Row>) => setRows(rows.map((r, j) => (j === i ? { ...r, ...p } : r)));

  async function scan(i: number) {
    setErr("");
    try {
      const k = await api("/ui/api/remote/scan", "POST", { host: rows[i].host, port: rows[i].port });
      if (k.trusted) set(i, { fp: k }); else setTrust({ i, k });
    } catch (e: any) { setErr(e.message); }
  }
  async function begin() {
    setBusy(true); setErr("");
    try {
      const targets = rows.map((r) => ({ host: r.host, port: r.port, user: r.user, roles: r.roles,
        password: r.auth === "password" ? r.password : undefined, private_key: r.auth === "key" ? r.private_key : undefined,
        passphrase: r.auth === "key" ? r.passphrase : undefined, sudo_password: r.sudo_password || undefined }));
      const r = await api("/ui/api/remote/jobs", "POST", { confirm: true, targets, concurrency: o.concurrency || rows.length,
        options: { harden: o.harden, cis_level: o.cis_level, versions: o.versions, firewall: o.firewall,
          ...(o.firewall === "yes" ? { admin_cidr: o.admin_cidr } : {}) } });
      // credentials leave the browser state as soon as the server has them
      setRows(rows.map((x) => ({ ...x, password: "", private_key: "", passphrase: "", sudo_password: "" })));
      setJobId(r.id); setStart(false);
      setJobs((await api("/ui/api/remote/jobs")).jobs);
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  }
  const ready = rows.every((r) => r.host && r.user && r.roles.length && r.fp && (r.auth === "password" ? r.password : r.private_key))
    && (o.firewall === "no" || /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(o.admin_cidr));
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader><CardTitle>Machines</CardTitle>
          <CardDescription>Credentials stay in the memory of the bootstrap server only while their machine installs, then they are dropped.
            Nothing is stored, logged or left on the machine (no key, no account, no sudoers entry).</CardDescription></CardHeader>
        <CardContent className="space-y-4">
          {rows.map((r, i) => (
            <div key={i} className="space-y-3 rounded-lg border p-4">
              <div className="grid gap-3 sm:grid-cols-[2fr_90px_1fr_auto]">
                <div className="space-y-1"><Label>IP or host name</Label><Input value={r.host} onChange={(e) => set(i, { host: e.target.value.trim(), fp: undefined })} placeholder="10.0.0.21" /></div>
                <div className="space-y-1"><Label>SSH port</Label><Input type="number" value={r.port} onChange={(e) => set(i, { port: Number(e.target.value), fp: undefined })} /></div>
                <div className="space-y-1"><Label>User</Label><Input value={r.user} onChange={(e) => set(i, { user: e.target.value.trim() })} /></div>
                <div className="flex items-end gap-1">
                  <Button variant="outline" onClick={() => scan(i)} disabled={!r.host}><KeyRound />{r.fp ? "Key trusted" : "Check host key"}</Button>
                  {rows.length > 1 ? <Button variant="ghost" size="icon" aria-label="Remove" onClick={() => setRows(rows.filter((_, j) => j !== i))}><Trash2 /></Button> : null}
                </div>
              </div>
              {r.fp ? <div className="text-xs text-muted-foreground">Host key {r.fp.type} <code>{r.fp.fingerprint}</code></div> : null}
              <div className="grid gap-3 md:grid-cols-2">
                <div className="space-y-1"><Label>Sign in with</Label>
                  <Select value={r.auth} onChange={(e) => set(i, { auth: e.target.value as any })}><option value="password">Password</option><option value="key">Private key</option></Select></div>
                {r.auth === "password" ? (
                  <div className="space-y-1"><Label>SSH password</Label><Input type="password" autoComplete="off" value={r.password} onChange={(e) => set(i, { password: e.target.value })} /></div>
                ) : (
                  <div className="space-y-1"><Label>Key passphrase (if any)</Label><Input type="password" autoComplete="off" value={r.passphrase} onChange={(e) => set(i, { passphrase: e.target.value })} /></div>
                )}
                {r.auth === "key" ? (
                  <div className="space-y-1 md:col-span-2"><Label>Private key</Label>
                    <Textarea rows={3} className="font-mono text-xs" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" value={r.private_key} onChange={(e) => set(i, { private_key: e.target.value })} />
                    <input type="file" className="text-xs" onChange={async (e) => { const f = e.target.files?.[0]; if (f) set(i, { private_key: await f.text() }); e.target.value = ""; }} /></div>) : null}
                {r.user !== "root" ? (
                  <div className="space-y-1"><Label>sudo password (empty if NOPASSWD)</Label><Input type="password" autoComplete="off" value={r.sudo_password} onChange={(e) => set(i, { sudo_password: e.target.value })} /></div>) : null}
              </div>
              <details className="rounded-md border p-3" open={!r.roles.length}>
                <summary className="cursor-pointer text-sm font-medium">Roles for this machine: {r.roles.length ? r.roles.map((x) => opts.roles.find((y: any) => y.id === x)?.label || x).join(", ") : "none yet"}</summary>
                <div className="mt-3"><RolePicker opts={opts} value={r.roles} onChange={(v) => set(i, { roles: v })} /></div>
              </details>
            </div>))}
          <Button variant="outline" onClick={() => setRows([...rows, { ...empty(), user: rows[rows.length - 1].user }])}><Plus />Add a machine</Button>
          <div className="grid gap-3 sm:grid-cols-4">
            <div className="space-y-1"><Label>CIS hardening</Label><Select value={o.harden} onChange={(e) => setO({ ...o, harden: e.target.value })}><option value="yes">On (recommended)</option><option value="no">Off</option></Select></div>
            <div className="space-y-1"><Label>CIS level</Label><Select value={o.cis_level} onChange={(e) => setO({ ...o, cis_level: Number(e.target.value) })}><option value={1}>Level 1</option><option value={2}>Level 2</option></Select></div>
            <div className="space-y-1"><Label>Versions</Label><Select value={o.versions} onChange={(e) => setO({ ...o, versions: e.target.value })}><option value="pinned">Pinned (tested)</option><option value="latest">Latest (untested)</option></Select></div>
            <div className="space-y-1"><Label>Machines at the same time</Label><Input type="number" min={0} value={o.concurrency || ""} onChange={(e) => setO({ ...o, concurrency: Number(e.target.value) })} placeholder="all at once" />
              <p className="text-xs text-muted-foreground">Empty or 0 installs every machine at once.</p></div>
            <div className="space-y-1"><Label>Host firewall (nftables)</Label><Select value={o.firewall} onChange={(e) => setO({ ...o, firewall: e.target.value })}><option value="no">Off (default)</option><option value="yes">On: allow-list from the cluster</option></Select></div>
            {o.firewall === "yes" ? <div className="space-y-1 sm:col-span-3"><Label>Admin network allowed to SSH and the web UIs</Label><Input value={o.admin_cidr} onChange={(e) => setO({ ...o, admin_cidr: e.target.value.trim() })} placeholder="10.10.0.0/24" /></div> : null}
          </div>
          {err ? <p className="text-sm text-destructive">{err}</p> : null}
          <Button disabled={!ready || busy} onClick={() => setStart(true)}><Play />Install on {rows.length} machine{rows.length > 1 ? "s" : ""}</Button>
          {!ready ? <p className="text-xs text-muted-foreground">Each machine needs a trusted host key, credentials and at least one role.</p> : null}
        </CardContent>
      </Card>

      <Confirm open={!!trust} onOpenChange={(v) => !v && setTrust(null)} title={`Trust the host key of ${trust?.k.host}?`}
        description="Compare it with the output of 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub' on the machine (console or another trusted path)."
        confirmLabel="Trust this key" destructive={trust?.k.changed}
        onConfirm={async () => { await api("/ui/api/remote/trust", "POST", { host: trust!.k.host, port: trust!.k.port, fingerprint: trust!.k.fingerprint, type: trust!.k.type }); set(trust!.i, { fp: { ...trust!.k, trusted: true } }); setTrust(null); }}>
        <div className="rounded-md bg-muted p-3 font-mono text-sm">{trust?.k.type} {trust?.k.fingerprint}</div>
        {trust?.k.changed ? <div className="flex gap-2 text-sm text-destructive"><ShieldAlert className="size-4" />This key differs from the one trusted before. The machine may have been reinstalled, or someone is in the middle.</div> : null}
      </Confirm>
      <Confirm open={start} onOpenChange={setStart} busy={busy} title="Start the remote install?" confirmLabel="Install" onConfirm={begin}
        description="The installer runs with sudo on each machine. Machines are installed in dependency order.">
        <div className="max-h-64 space-y-1 overflow-auto text-sm">{rows.map((r) => (
          <div key={r.host} className="rounded border p-2"><span className="font-medium">{r.user}@{r.host}:{r.port}</span>
            <div className="text-xs text-muted-foreground">{r.roles.map((x) => opts.roles.find((y: any) => y.id === x)?.label || x).join(", ")}</div></div>))}
          <div className="text-xs text-muted-foreground">Hardening {o.harden === "yes" ? `on (CIS level ${o.cis_level})` : "off"} · firewall {o.firewall === "yes" ? `on, admin ${o.admin_cidr}` : "off"} · versions {o.versions}</div></div>
      </Confirm>

      <Jobs jobs={jobs} setJobs={setJobs} jobId={jobId} setJobId={setJobId} />
    </div>
  );
}

function Jobs({ jobs, setJobs, jobId, setJobId }: any) {
  const [job, setJob] = React.useState<any>(null);
  const pos = React.useRef<Record<string, number>>({});
  const logs = React.useRef<Record<string, string[]>>({});
  const [, force] = React.useState(0);
  const [resume, setResume] = React.useState(false);
  const [cred, setCred] = React.useState<Record<string, any>>({});
  const [err, setErr] = React.useState("");
  React.useEffect(() => {
    pos.current = {}; logs.current = {}; setJob(null);
    if (!jobId) return;
    let stop = false;
    const tick = async () => {
      try {
        const v = await api(`/ui/api/remote/jobs/${jobId}?since=${encodeURIComponent(JSON.stringify(pos.current))}`);
        for (const t of v.targets) { logs.current[t.key] = [...(logs.current[t.key] || []), ...t.log].slice(-2000); pos.current[t.key] = t.log_total; }
        setJob(v); force((x) => x + 1);
        if (v.state === "running" && !stop) setTimeout(tick, 2000);
        else setJobs((await api("/ui/api/remote/jobs")).jobs);
      } catch { if (!stop) setTimeout(tick, 4000); }
    };
    tick();
    return () => { stop = true; };
  }, [jobId, setJobs]);
  if (!jobs.length) return null;
  const failed = job?.targets.filter((t: any) => t.state === "failed") || [];
  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between gap-2">
        <div><CardTitle>Install jobs</CardTitle><CardDescription>Live output of each machine. The audit trail is in the event log.</CardDescription></div>
        <Select className="w-auto" value={jobId || ""} onChange={(e) => setJobId(e.target.value)}>
          {jobs.map((j: any) => <option key={j.id} value={j.id}>{fmtTime(j.created_at)} · {j.kind} · {j.state}</option>)}</Select>
      </CardHeader>
      <CardContent className="space-y-3">
        {job?.targets.map((t: any) => (
          <details key={t.key} className="rounded-lg border" open={t.state !== "done"}>
            <summary className="flex cursor-pointer flex-wrap items-center gap-2 p-3 text-sm">
              <span className="font-medium">{t.user}@{t.key}</span><Status value={t.state} />
              <span className="text-xs text-muted-foreground">{t.roles.join(", ")}{t.attempts > 1 ? ` · attempt ${t.attempts}` : ""}</span>
              {t.error ? <span className="text-xs text-destructive">{t.error}</span> : null}
            </summary>
            <pre className="max-h-80 overflow-auto border-t bg-muted/40 p-3 text-xs leading-relaxed">{(logs.current[t.key] || []).join("\n") || "waiting..."}</pre>
          </details>))}
        {failed.length && job.state !== "running" ? (
          <Button variant="outline" onClick={() => setResume(true)}><RotateCcw />Re-run the {failed.length} failed machine{failed.length > 1 ? "s" : ""}</Button>) : null}
        <Confirm open={resume} onOpenChange={setResume} title="Re-run the failed machines?" confirmLabel="Re-run"
          onConfirm={async () => {
            setErr("");
            try {
              const r = await api(`/ui/api/remote/jobs/${jobId}/resume`, "POST", { confirm: true,
                targets: Object.entries(cred).map(([key, c]: any) => ({ key, ...c })) });
              setResume(false); setCred({}); setJobId(r.id);
            } catch (x: any) { setErr(x.message); }
          }}
          description="Credentials were not kept: give them again. The installer resumes where it stopped (finished steps are skipped).">
          {failed.map((t: any) => (
            <div key={t.key} className="space-y-2 rounded border p-3">
              <div className="text-sm font-medium">{t.user}@{t.key}</div>
              <Input type="password" placeholder="SSH password (or paste a key below)" autoComplete="off"
                onChange={(e) => setCred({ ...cred, [t.key]: { ...cred[t.key], password: e.target.value } })} />
              <Textarea rows={2} className="font-mono text-xs" placeholder="private key (optional)"
                onChange={(e) => setCred({ ...cred, [t.key]: { ...cred[t.key], private_key: e.target.value } })} />
              {t.user !== "root" ? <Input type="password" placeholder="sudo password (empty if NOPASSWD)" autoComplete="off"
                onChange={(e) => setCred({ ...cred, [t.key]: { ...cred[t.key], sudo_password: e.target.value } })} /> : null}
            </div>))}
          {err ? <p className="text-sm text-destructive">{err}</p> : null}
        </Confirm>
      </CardContent>
    </Card>
  );
}

function Export({ opts, isAdmin }: any) {
  const [sel, setSel] = React.useState<string[]>([]);
  const [o, setO] = React.useState({ mode: "combined", harden: "yes", cis_level: "1", deploy_mode: "auto", ship_logs: "yes", forwarder: "auto", versions: "pinned", sources: [] as string[], firewall: "no", admin_cidr: "" });
  const [confirm, setConfirm] = React.useState(false);
  const url = () => {
    const q = new URLSearchParams({ mode: o.mode, roles: sel.join(","), harden: o.harden, level: o.cis_level, deploy_mode: o.deploy_mode,
      ship_logs: o.ship_logs, forwarder: o.forwarder, versions: o.versions, sources: o.sources.join(","), firewall: o.firewall, admin_cidr: o.admin_cidr });
    return `/ui/api/export/script?${q}`;
  };
  return (
    <div className="grid gap-6 lg:grid-cols-[1fr_340px]">
      <Card>
        <CardHeader><CardTitle>Tools</CardTitle><CardDescription>Each script holds the installer, the roles you pick and this cluster's address and pin. It asks for the install password when it runs.</CardDescription></CardHeader>
        <CardContent><RolePicker opts={opts} value={sel} onChange={setSel} onlyPlanned={false} /></CardContent>
      </Card>
      <Card className="h-fit">
        <CardHeader><CardTitle className="text-base">Options</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          <div className="space-y-1"><Label>Script</Label><Select value={o.mode} onChange={(e) => setO({ ...o, mode: e.target.value })}>
            <option value="combined">One script for the selected tools</option><option value="single">One script per tool (tar.gz)</option><option value="all">All-in-one (every role, pick at run time)</option></Select></div>
          <div className="space-y-1"><Label>CIS hardening</Label><Select value={o.harden} onChange={(e) => setO({ ...o, harden: e.target.value })}>
            <option value="yes">On (recommended)</option><option value="ask">Ask at install [Y/n]</option><option value="no">Off</option></Select></div>
          <div className="space-y-1"><Label>CIS level</Label><Select value={o.cis_level} onChange={(e) => setO({ ...o, cis_level: e.target.value })}><option value="1">Level 1</option><option value="2">Level 2</option></Select></div>
          <div className="space-y-1"><Label>Host firewall (nftables)</Label><Select value={o.firewall} onChange={(e) => setO({ ...o, firewall: e.target.value })}>
            <option value="no">Off (default)</option><option value="ask">Ask at install [y/N]</option><option value="yes">On</option></Select></div>
          {o.firewall !== "no" ? <div className="space-y-1"><Label>Admin network (CIDR)</Label><Input value={o.admin_cidr} onChange={(e) => setO({ ...o, admin_cidr: e.target.value.trim() })} placeholder="10.10.0.0/24" /></div> : null}
          <div className="space-y-1"><Label>Install method</Label><Select value={o.deploy_mode} onChange={(e) => setO({ ...o, deploy_mode: e.target.value })}>
            <option value="auto">Auto (per tool)</option><option value="native">OS packages</option><option value="docker">Docker</option></Select></div>
          <div className="space-y-1"><Label>Logs of the machine</Label><Select value={o.forwarder} onChange={(e) => setO({ ...o, forwarder: e.target.value })}>
            <option value="auto">Through the queue (forwarder + Kafka), spread automatically</option>
            {opts.forwarders.map((f: string) => <option key={f} value={f}>Through {f}</option>)}
            <option value="direct">Direct to Wazuh (no queue)</option></Select></div>
          <div className="space-y-1"><Label>Versions</Label><Select value={o.versions} onChange={(e) => setO({ ...o, versions: e.target.value })}>
            <option value="pinned">Pinned (tested)</option><option value="latest">Latest stable (untested)</option></Select></div>
          <details><summary className="cursor-pointer text-sm">Optional log sources ({o.sources.length})</summary>
            <div className="mt-2 max-h-56 space-y-1 overflow-auto">{opts.sources.map((s: any) => (
              <label key={s.id} className="flex gap-2 text-xs"><input type="checkbox" checked={o.sources.includes(s.id)}
                onChange={(e) => setO({ ...o, sources: e.target.checked ? [...o.sources, s.id] : o.sources.filter((x) => x !== s.id) })} />{s.title}</label>))}</div></details>
          <Button className="w-full" disabled={!isAdmin || (o.mode !== "all" && !sel.length)} onClick={() => setConfirm(true)}><Download />Download</Button>
          {!isAdmin ? <p className="text-xs text-muted-foreground">Only the admin account can export scripts.</p> : null}
        </CardContent>
      </Card>
      <Confirm open={confirm} onOpenChange={setConfirm} title="Download the install script?" confirmLabel="Download"
        onConfirm={() => { window.location.href = url(); setConfirm(false); }}
        description="Run it as root on the target machine. It registers with this server using the install password.">
        <div className="flex flex-wrap gap-1">{(o.mode === "all" ? ["every role"] : sel.map((x) => opts.roles.find((y: any) => y.id === x)?.label || x)).map((x: string) => <Badge key={x} variant="secondary">{x}</Badge>)}</div>
      </Confirm>
    </div>
  );
}
