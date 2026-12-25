"use client";
import * as React from "react";
import { AlertTriangle, Check, CheckCircle2, Info, Lock, LockOpen, PlugZap, ServerCog, XCircle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label, Textarea } from "@/components/ui/input";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { Confirm } from "@/components/confirm";
import { PageTitle } from "@/components/shell";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

type Design = any;
const STEPS = ["core", "queue", "ha", "modules", "review"] as const;
type Step = (typeof STEPS)[number];

export function Wizard({ initial, isAdmin, catalogue }: { initial: Design; isAdmin: boolean; catalogue: any }) {
  const [d, setD] = React.useState<Design>(initial);
  const firstOpen = (STEPS.find((s) => s !== "review" && !initial.locked[s]) || "review") as Step;
  const [step, setStep] = React.useState<Step>(firstOpen);
  const [err, setErr] = React.useState("");
  const [note, setNote] = React.useState<string[]>([]);
  const [confirm, setConfirm] = React.useState<null | { kind: "lock" | "unlock" | "apply"; stage?: string }>(null);
  const [busy, setBusy] = React.useState(false);
  const labels = React.useMemo(() => Object.fromEntries(catalogue.groups.flatMap((g: any) => g.tools.map((t: any) => [t.id, t]))), [catalogue]);

  async function call(path: string, body?: any, method = "POST") {
    setErr(""); setBusy(true);
    try {
      const r = await api(path, method, body);
      if (r && r.stages) setD(r);
      if (r && r.added?.length) setNote(r.added.map((x: string) => `Added ${x}`));
      if (r && r.warnings_on_lock?.length) setNote(r.warnings_on_lock);
      return r;
    } catch (e: any) { setErr(e.message); return null; } finally { setBusy(false); }
  }
  const stage = (id: string) => d.stages.find((s: any) => s.id === id);
  const reachable = (s: Step) => s === "core" || STEPS.slice(0, STEPS.indexOf(s)).every((p) => p === "review" || d.locked[p]);

  return (
    <>
      <PageTitle title="Setup wizard">Declare the cluster in order. Each stage is checked and locked before the next one
        opens; unlocking a stage reopens every later stage. Nodes can register once the plan is applied.</PageTitle>
      <ol className="mb-6 grid grid-cols-2 gap-2 sm:grid-cols-5">
        {STEPS.map((s, i) => {
          const st = s === "review" ? { title: "Review and apply", locked: !!d.applied_at } : stage(s);
          const can = reachable(s);
          return (
            <li key={s}>
              <button disabled={!can} onClick={() => setStep(s)}
                className={cn("flex w-full items-center gap-2 rounded-lg border p-3 text-left text-sm transition-colors",
                  step === s ? "border-primary bg-primary/5" : "bg-card", !can && "opacity-50")}>
                <span className={cn("flex size-7 shrink-0 items-center justify-center rounded-full border text-xs font-semibold",
                  st.locked ? "border-success bg-success text-white" : step === s ? "border-primary text-primary" : "")}>
                  {st.locked ? <Check className="size-4" /> : i + 1}
                </span>
                <span className="leading-tight">{st.title}</span>
              </button>
            </li>
          );
        })}
      </ol>
      {err ? <div className="mb-4 flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/5 p-3 text-sm text-destructive"><XCircle className="mt-0.5 size-4" />{err}</div> : null}
      {note.length ? <div className="mb-4 rounded-md border bg-accent/40 p-3 text-sm">{note.map((n) => <div key={n}>{n}</div>)}
        <button className="mt-1 text-xs underline" onClick={() => setNote([])}>dismiss</button></div> : null}

      {step === "core" || step === "queue" ? (
        <CountsStage d={d} st={stage(step)} labels={labels} isAdmin={isAdmin} call={call} tierPicker={step === "core"} />
      ) : null}
      {step === "ha" ? <HaStage d={d} st={stage("ha")} isAdmin={isAdmin} call={call} /> : null}
      {step === "modules" ? <ModulesStage d={d} st={stage("modules")} labels={labels} catalogue={catalogue} isAdmin={isAdmin} call={call} /> : null}
      {step === "review" ? <Review d={d} /> : null}

      {isAdmin ? (
        <div className="sticky bottom-0 mt-6 flex flex-wrap items-center justify-end gap-2 border-t bg-background/95 py-3 backdrop-blur">
          {step !== "review" ? (
            stage(step).locked ? (
              <Button variant="outline" onClick={() => setConfirm({ kind: "unlock", stage: step })}><LockOpen />Unlock this stage</Button>
            ) : (
              <Button disabled={busy || stage(step).errors.length > 0} onClick={() => setConfirm({ kind: "lock", stage: step })}><Lock />Check and lock</Button>
            )
          ) : (
            <Button disabled={busy || !d.ready_to_apply || !!d.applied_at} onClick={() => setConfirm({ kind: "apply" })}>
              <ServerCog />{d.applied_at ? "Plan applied" : "Apply the plan"}</Button>
          )}
          {step !== "review" && stage(step).locked ? (
            <Button onClick={() => setStep(STEPS[STEPS.indexOf(step) + 1])}>Next stage</Button>) : null}
        </div>
      ) : null}

      <Confirm open={!!confirm} onOpenChange={(v) => !v && setConfirm(null)} busy={busy}
        title={confirm?.kind === "apply" ? "Apply this plan?" : confirm?.kind === "lock" ? `Lock "${stage(confirm.stage!)?.title}"?` : `Unlock "${stage(confirm?.stage || "core")?.title}"?`}
        description={confirm?.kind === "apply" ? "Nodes can then register with exactly these roles and counts."
          : confirm?.kind === "lock" ? "The counts and existing components of this stage are fixed until you unlock it. The next stage opens."
          : "This stage and every later stage unlock, and the plan must be applied again. Node registration pauses until then."}
        confirmLabel={confirm?.kind === "apply" ? "Apply" : confirm?.kind === "lock" ? "Lock" : "Unlock"}
        destructive={confirm?.kind === "unlock"}
        onConfirm={async () => {
          const c = confirm!;
          const r = c.kind === "apply" ? await call("/ui/api/design/apply") : await call(`/ui/api/design/stage/${c.stage}/${c.kind}`);
          setConfirm(null);
          if (r && c.kind === "lock") setStep(STEPS[STEPS.indexOf(c.stage as Step) + 1]);
        }}>
        {confirm?.kind === "apply" ? <ToolList d={d} compact /> : null}
      </Confirm>
    </>
  );
}

function Problems({ st }: { st: any }) {
  if (!st.errors.length && !st.warnings.length) return (
    <div className="flex items-center gap-2 text-sm text-success"><CheckCircle2 className="size-4" />Ready to lock.</div>);
  return (
    <div className="space-y-1.5 text-sm">
      {st.errors.map((e: string) => <div key={e} className="flex gap-2 text-destructive"><XCircle className="mt-0.5 size-4 shrink-0" />{e}</div>)}
      {st.warnings.map((w: string) => <div key={w} className="flex gap-2 text-warning"><AlertTriangle className="mt-0.5 size-4 shrink-0" />{w}</div>)}
    </div>
  );
}

function Counter({ value, onChange, disabled }: { value: number; onChange: (n: number) => void; disabled?: boolean }) {
  return (
    <div className="inline-flex items-center rounded-md border">
      <button className="px-2.5 py-1 disabled:opacity-40" disabled={disabled || value <= 0} onClick={() => onChange(value - 1)} aria-label="fewer">-</button>
      <span className="w-8 text-center text-sm tabular-nums">{value}</span>
      <button className="px-2.5 py-1 disabled:opacity-40" disabled={disabled || value >= 99} onClick={() => onChange(value + 1)} aria-label="more">+</button>
    </div>
  );
}

function CountsStage({ d, st, labels, isAdmin, call, tierPicker }: any) {
  const locked = st.locked || !isAdmin;
  const replaced = new Set(st.existing.filter((c: any) => d.existing[c.id]).flatMap((c: any) => c.replaces));
  return (
    <div className="grid gap-6 lg:grid-cols-[1fr_380px]">
      <div className="space-y-6">
        <Card>
          <CardHeader><CardTitle>{st.title}</CardTitle><CardDescription>{st.about}</CardDescription></CardHeader>
          <CardContent className="space-y-4">
            {tierPicker ? (
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm text-muted-foreground">Size tier (pre-fills the counts):</span>
                {d.tiers.map((t: string) => (
                  <Button key={t} size="sm" variant={d.tier === t ? "default" : "outline"} disabled={locked}
                    onClick={() => call("/ui/api/design/tier", { tier: t })}>{t}</Button>))}
              </div>) : null}
            <div className="divide-y rounded-lg border">
              {st.roles.map((r: string) => (
                <div key={r} className="flex flex-col gap-2 p-3 sm:flex-row sm:items-center sm:justify-between">
                  <div><div className="font-medium">{labels[r]?.label || r}</div><div className="text-xs text-muted-foreground">{labels[r]?.desc}</div></div>
                  {replaced.has(r) ? <Badge variant="info">your existing one</Badge> :
                    <Counter value={d.counts[r] || 0} disabled={locked} onChange={(n) => call("/ui/api/design/counts", { [r]: n })} />}
                </div>))}
            </div>
          </CardContent>
        </Card>
        {st.id === "core" ? <WazuhVersionCard isAdmin={isAdmin} stageLocked={locked} onSaved={() => call("/ui/api/design", undefined, "GET")} /> : null}
        {st.existing.map((c: any) => <Existing key={c.id} comp={c} d={d} locked={locked} call={call} />)}
      </div>
      <Card className="h-fit"><CardHeader><CardTitle className="text-base">Checks</CardTitle></CardHeader><CardContent><Problems st={st} /></CardContent></Card>
    </div>
  );
}

function Existing({ comp, d, locked, call }: any) {
  const on = !!d.existing[comp.id];
  const params = d.existing[comp.id] || {};
  const secretsSet: string[] = d.existing_secrets?.[comp.id] || [];
  const chk = d.checks?.[comp.id];
  const [form, setForm] = React.useState<Record<string, string>>({});
  const [settings, setSettings] = React.useState<any>(null);
  const val = (f: any) => form[f.id] ?? (Array.isArray(params[f.id]) ? params[f.id].join(",") : params[f.id] ?? "");
  return (
    <Card className={on ? "border-primary/40" : ""}>
      <CardHeader className="flex-row items-center justify-between gap-3">
        <div><CardTitle className="flex items-center gap-2 text-base"><PlugZap className="size-4" />Do you already have {comp.title}?</CardTitle>
          <CardDescription>Yes: give its connection settings; it is checked, integrated, and not installed.</CardDescription></div>
        <div className="flex shrink-0 gap-1">
          <Button size="sm" variant={on ? "default" : "outline"} disabled={locked} onClick={() => !on && call(`/ui/api/design/existing/${comp.id}`, { params: {} })}>Yes</Button>
          <Button size="sm" variant={!on ? "default" : "outline"} disabled={locked} onClick={() => on && call(`/ui/api/design/existing/${comp.id}`, { enabled: false })}>No, install it</Button>
        </div>
      </CardHeader>
      {on ? (
        <CardContent className="space-y-4">
          <div className="grid gap-3 md:grid-cols-2">
            {comp.fields.map((f: any) => (
              <div key={f.id} className={cn("space-y-1.5", f.type === "pem" && "md:col-span-2")}>
                <Label>{f.label}{f.required ? " *" : ""}</Label>
                {f.type === "pem" ? (
                  <Textarea rows={4} disabled={locked} placeholder="-----BEGIN CERTIFICATE-----" value={val(f)}
                    onChange={(e) => setForm({ ...form, [f.id]: e.target.value })} className="font-mono text-xs" />
                ) : (
                  <Input disabled={locked} type={f.type === "secret" ? "password" : "text"} autoComplete="off"
                    placeholder={f.type === "secret" ? (secretsSet.includes(f.id) ? "stored in the vault (type to replace)" : "") : f.hint || f.default || ""}
                    value={f.type === "secret" ? form[f.id] ?? "" : val(f)} onChange={(e) => setForm({ ...form, [f.id]: e.target.value })} />
                )}
              </div>))}
          </div>
          <p className="text-xs text-muted-foreground">Passwords and keys go to the encrypted vault of the bootstrap server; they are never shown again
            and never written to the plan, the logs or the report.</p>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" disabled={locked} onClick={async () => { const r = await call(`/ui/api/design/existing/${comp.id}`, { params: form }); if (r) setForm({}); }}>Save</Button>
            <Button size="sm" variant="outline" disabled={locked} onClick={() => call(`/ui/api/design/existing/${comp.id}/check`)}>Check the connection</Button>
            <Button size="sm" variant="outline" onClick={async () => setSettings(await api(`/ui/api/design/existing/${comp.id}/settings`))}>Settings to apply on your side</Button>
          </div>
          {chk ? (
            <div className="rounded-md border p-3 text-sm">
              <div className={cn("mb-1 font-medium", chk.ok ? "text-success" : "text-destructive")}>{chk.ok ? "Connection check passed" : "Connection check failed"}</div>
              {chk.results.map((r: any, i: number) => (
                <div key={i} className="flex gap-2 text-xs">{r.ok ? <Check className="size-3.5 text-success" /> : <XCircle className="size-3.5 text-destructive" />}{r.detail}</div>))}
            </div>) : null}
          <Dialog open={!!settings} onOpenChange={(v) => !v && setSettings(null)}>
            <DialogContent className="max-w-3xl">
              <DialogHeader><DialogTitle>Apply on your {comp.title}</DialogTitle>
                <DialogDescription>Generated from the plan and the machines registered so far.</DialogDescription></DialogHeader>
              {settings?.blocks.map((b: any) => (
                <div key={b.title} className="space-y-1"><div className="text-sm font-medium">{b.title}</div>
                  <pre className="max-h-64 overflow-auto rounded-md bg-muted p-3 text-xs whitespace-pre-wrap">{b.text}</pre></div>))}
            </DialogContent>
          </Dialog>
        </CardContent>) : null}
    </Card>
  );
}

function HaStage({ d, st, isAdmin, call }: any) {
  const locked = st.locked || !isAdmin;
  const accepted = new Set(d.accepted_spof);
  return (
    <div className="grid gap-6 lg:grid-cols-[1fr_380px]">
      <Card>
        <CardHeader><CardTitle>{st.title}</CardTitle><CardDescription>{st.about}</CardDescription></CardHeader>
        <CardContent className="space-y-3">
          {d.spofs.length === 0 ? <div className="flex items-center gap-2 text-sm text-success"><CheckCircle2 className="size-4" />No single point of failure.</div> : null}
          {d.spofs.map((x: any) => (
            <label key={x.id} className="flex cursor-pointer gap-3 rounded-lg border p-3">
              <input type="checkbox" className="mt-1 size-4" disabled={locked} checked={accepted.has(x.id)}
                onChange={(e) => { const n = new Set(accepted); e.target.checked ? n.add(x.id) : n.delete(x.id); call("/ui/api/design/spof", { accept: [...n] }); }} />
              <div><div className="font-medium">{x.label}: {x.count} of {x.need} recommended</div>
                <div className="text-sm text-muted-foreground">{x.why}</div>
                <div className="mt-1 text-xs">Tick to accept it, or unlock an earlier stage to add machines.</div></div>
            </label>))}
          <div className="rounded-md bg-muted/60 p-3 text-xs text-muted-foreground">
            <Info className="mr-1 inline size-3.5" />Agents know every manager, Linux machines know every forwarder and the managers read Kafka
            themselves, so these fail over on their own. Syslog devices and analysts use one address: give the forwarders and the
            dashboards a floating address below.
          </div>
        </CardContent>
      </Card>
      <div className="space-y-6">
        <Card className="h-fit"><CardHeader><CardTitle className="text-base">Checks</CardTitle></CardHeader><CardContent><Problems st={st} /></CardContent></Card>
      </div>
      <NetworkPanel isAdmin={isAdmin} onSaved={() => call("/ui/api/design", undefined, "GET")} />
    </div>
  );
}

const WAZUH_CHOICES = [
  { id: "4.14", title: "Wazuh 4.14", about: "The tested default: every integration of this installer, agents fail over between managers." },
  { id: "5.0", title: "Wazuh 5.0", about: "New engine and Sigma rules. Ubuntu 24.04 or 26.04 for the core; IRIS, MISP and Shuffle are wired by hand; no cloud-logs." },
];

// Wazuh branch of the cluster (option wazuh_major): fixed once a Wazuh machine has registered
function WazuhVersionCard({ isAdmin, stageLocked, onSaved }: { isAdmin: boolean; stageLocked: boolean; onSaved: () => void }) {
  const [cur, setCur] = React.useState("4.14");
  const [fixed, setFixed] = React.useState(false);
  const [msg, setMsg] = React.useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = React.useState(false);
  React.useEffect(() => {
    api("/ui/api/design/options").then((r: any) => { setCur(r.wazuh_major || "4.14"); setFixed(!!r.wazuh_major_locked); }).catch(() => {});
  }, []);
  const disabled = !isAdmin || stageLocked || fixed || busy;
  async function pick(id: string) {
    if (id === cur) return;
    setBusy(true); setMsg(null);
    try {
      const r: any = await api("/ui/api/design/options", "POST", { wazuh_major: id });
      setCur(r.wazuh_major || id); setMsg({ ok: true, text: `Wazuh ${r.wazuh_major || id} selected.` }); onSaved();
    } catch (e: any) { setMsg({ ok: false, text: e.message }); } finally { setBusy(false); }
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Wazuh version</CardTitle>
        <CardDescription>{fixed ? "Fixed: Wazuh machines are already registered, and Wazuh has no in-place change between 4 and 5."
          : "Chosen once, before the first Wazuh machine registers."}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2" role="radiogroup" aria-label="Wazuh version">
          {WAZUH_CHOICES.map((c) => (
            <button key={c.id} id={`wazuh-${c.id}`} role="radio" aria-checked={cur === c.id} disabled={disabled} onClick={() => pick(c.id)}
              className={cn("rounded-lg border p-3 text-left transition-colors", cur === c.id ? "border-primary ring-2 ring-primary/30" : "hover:bg-accent/40",
                disabled && "cursor-not-allowed opacity-80")}>
              <div className="flex items-center justify-between gap-2"><span className="font-medium">{c.title}</span>
                {cur === c.id ? <Badge variant="info">selected</Badge> : c.id === "4.14" ? <Badge variant="secondary">default</Badge> : null}</div>
              <p className="mt-1 text-xs text-muted-foreground">{c.about}</p>
            </button>))}
        </div>
        {msg ? <div className={cn("text-sm", msg.ok ? "text-success" : "text-destructive")}>{msg.text}</div> : null}
      </CardContent>
    </Card>
  );
}

const NET_FIELDS: { id: string; label: string; hint: string; group: "net" | "vip" }[] = [
  { id: "trusted_cidr", label: "Log sources", hint: "10.0.0.0/8", group: "net" },
  { id: "cluster_cidr", label: "Cluster machines", hint: "10.20.0.0/24", group: "net" },
  { id: "admin_cidr", label: "Admin network", hint: "10.30.0.0/24", group: "net" },
  { id: "intake_vip", label: "Forwarders (syslog, HTTP)", hint: "10.20.0.50", group: "vip" },
  { id: "dashboard_vip", label: "Wazuh dashboards", hint: "10.20.0.51", group: "vip" },
];

// Network classes of the firewalls and the floating addresses (keepalived) of the forwarders and dashboards
function NetworkPanel({ isAdmin, onSaved }: { isAdmin: boolean; onSaved: () => void }) {
  const [v, setV] = React.useState<Record<string, string>>({});
  const [saved, setSaved] = React.useState<Record<string, string>>({});
  const [installed, setInstalled] = React.useState(false);
  const [msg, setMsg] = React.useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = React.useState(false);
  React.useEffect(() => {
    api("/ui/api/design/options").then((r: any) => {
      const x = Object.fromEntries(NET_FIELDS.map((f) => [f.id, r[f.id] || ""]));
      setV(x); setSaved(x); setInstalled(!!r.machines_installed);
    }).catch(() => {});
  }, []);
  const dirty = NET_FIELDS.some((f) => (v[f.id] || "") !== (saved[f.id] || ""));
  async function save() {
    setBusy(true); setMsg(null);
    const body = Object.fromEntries(NET_FIELDS.filter((f) => (v[f.id] || "") !== (saved[f.id] || "")).map((f) => [f.id, v[f.id] || ""]));
    try {
      const r: any = await api("/ui/api/design/options", "POST", body);
      const x = Object.fromEntries(NET_FIELDS.map((f) => [f.id, r[f.id] || ""]));
      setV(x); setSaved(x);
      setMsg({ ok: true, text: installed ? "Saved. Run install.sh --refresh on the machines it concerns to apply it." : "Saved." });
      onSaved();
    } catch (e: any) { setMsg({ ok: false, text: e.message }); } finally { setBusy(false); }
  }
  const field = (f: (typeof NET_FIELDS)[number]) => (
    <div key={f.id} className="space-y-1.5">
      <Label htmlFor={`net-${f.id}`}>{f.label}</Label>
      <Input id={`net-${f.id}`} value={v[f.id] || ""} placeholder={f.hint} disabled={!isAdmin || busy} inputMode="decimal"
        onChange={(e) => setV({ ...v, [f.id]: e.target.value.trim() })} className="font-mono" />
    </div>
  );
  return (
    <Card className="lg:col-span-2">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base"><PlugZap className="size-4 text-primary" />Networks and floating addresses</CardTitle>
        <CardDescription>Each port opens to one network only: cluster ports to the cluster machines, log intake to the log sources, web
          UIs and SSH to the admin network. A floating address moves to a healthy forwarder or dashboard within seconds (one layer-2
          network; in a cloud, use its load balancer instead).</CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        <div className="space-y-2">
          <div className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Networks (IPv4 CIDR)</div>
          <div className="grid gap-4 sm:grid-cols-3">{NET_FIELDS.filter((f) => f.group === "net").map(field)}</div>
        </div>
        <div className="space-y-2">
          <div className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Floating addresses (a free IPv4 address in the machines' network)</div>
          <div className="grid gap-4 sm:grid-cols-2">{NET_FIELDS.filter((f) => f.group === "vip").map(field)}</div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className={cn("text-sm", msg ? (msg.ok ? "text-success" : "text-destructive") : "text-muted-foreground")}>
            {msg ? msg.text : "Leave a field empty to use the default: the log sources network, and no floating address."}
          </div>
          {isAdmin ? <Button onClick={save} disabled={!dirty || busy}><Check />Save networks</Button> : null}
        </div>
      </CardContent>
    </Card>
  );
}

function ModulesStage({ d, st, labels, catalogue, isAdmin, call }: any) {
  const locked = st.locked || !isAdmin;
  const replaced = new Set(Object.keys(d.existing).flatMap((c: string) => st.existing.find((e: any) => e.id === c)?.replaces || []));
  const mods = new Set(d.module_roles);
  const hostChoices = new Set(d.host_role_choices);
  return (
    <div className="space-y-6">
      <div className="grid gap-4 md:grid-cols-3">
        {Object.entries(d.packages).map(([id, p]: any) => (
          <button key={id} disabled={locked} onClick={() => call("/ui/api/design/package", { package: id })}
            className={cn("rounded-xl border bg-card p-4 text-left transition-colors", d.package === id ? "border-primary ring-2 ring-primary/30" : "hover:bg-accent/40", locked && "cursor-not-allowed")}>
            <div className="flex items-center justify-between"><span className="font-semibold">{p.title}</span>{d.package === id ? <Badge variant="info">selected</Badge> : null}</div>
            <p className="mt-1 text-sm text-muted-foreground">{p.about}</p>
          </button>))}
      </div>
      <div className="grid gap-6 lg:grid-cols-[1fr_380px]">
        <div className="space-y-4">
          {catalogue.groups.map((g: any) => {
            const tools = g.tools.filter((t: any) => mods.has(t.id) || hostChoices.has(t.id));
            if (!tools.length) return null;
            return (
              <Card key={g.id}>
                <CardHeader className="pb-2"><CardTitle className="text-base">{g.title}</CardTitle></CardHeader>
                <CardContent className="divide-y p-0">
                  {tools.map((t: any) => (
                    <div key={t.id} className="flex flex-col gap-2 px-5 py-3 sm:flex-row sm:items-center sm:justify-between">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2 font-medium">{t.label}
                          {t.minimal ? <Badge variant="secondary">Minimal</Badge> : null}
                          {t.host_role ? <Badge variant="outline">on your hosts</Badge> : null}</div>
                        <div className="text-xs text-muted-foreground">{t.desc}</div>
                        {t.needs_you ? <div className="text-xs text-warning">Needs {t.needs_you}</div> : null}
                      </div>
                      {replaced.has(t.id) ? <Badge variant="info">your existing one</Badge> : t.host_role ? (
                        <input type="checkbox" className="size-4" disabled={locked} checked={d.host_roles.includes(t.id)}
                          onChange={(e) => call("/ui/api/design/host-roles", { roles: e.target.checked ? [...d.host_roles, t.id] : d.host_roles.filter((x: string) => x !== t.id) })} />
                      ) : <Counter value={d.counts[t.id] || 0} disabled={locked} onChange={(n) => call("/ui/api/design/counts", { [t.id]: n })} />}
                    </div>))}
                </CardContent>
              </Card>);
          })}
          {st.existing.map((c: any) => <Existing key={c.id} comp={c} d={d} locked={locked} call={call} />)}
        </div>
        <div className="space-y-4">
          <Card className="h-fit"><CardHeader><CardTitle className="text-base">Checks</CardTitle></CardHeader><CardContent><Problems st={st} /></CardContent></Card>
          <Estimate d={d} />
        </div>
      </div>
    </div>
  );
}

function Estimate({ d }: { d: Design }) {
  const e = d.estimate;
  return (
    <Card>
      <CardHeader><CardTitle className="text-base">Machines needed</CardTitle>
        <CardDescription>{e.count} machines · {e.vcpu} vCPU · {e.ram_gb} GB RAM · {(e.disk_gb / 1000).toFixed(1)} TB disk</CardDescription></CardHeader>
      <CardContent className="max-h-80 space-y-1 overflow-auto text-xs">
        {e.machines.map((m: any) => (
          <div key={m.name} className="flex justify-between gap-2 border-b py-1 last:border-0">
            <span className="min-w-0 truncate">{m.labels.join(" + ")}</span>
            <span className="shrink-0 tabular-nums text-muted-foreground">{m.vcpu} vCPU / {m.ram_gb} GB</span></div>))}
        <p className="pt-2 text-muted-foreground">{e.note}</p>
      </CardContent>
    </Card>
  );
}

function ToolList({ d, compact }: { d: Design; compact?: boolean }) {
  return (
    <div className={cn("grid gap-3", !compact && "md:grid-cols-2")}>
      {d.tools.map((g: any) => (
        <div key={g.id} className="rounded-lg border p-3">
          <div className="mb-1 text-sm font-semibold">{g.title}</div>
          {g.tools.map((t: any) => (
            <div key={t.id} className="flex justify-between gap-3 py-0.5 text-sm">
              <span className="min-w-0"><span className="font-medium">{t.label}</span>{!compact ? <span className="block text-xs text-muted-foreground">{t.desc}</span> : null}</span>
              <span className="shrink-0 text-xs text-muted-foreground">{t.mode === "install" ? `x${t.count}` : t.mode === "existing" ? "existing" : "on hosts"}</span>
            </div>))}
        </div>))}
    </div>
  );
}

function Review({ d }: { d: Design }) {
  return (
    <div className="grid gap-6 lg:grid-cols-[1fr_380px]">
      <Card>
        <CardHeader><CardTitle>What this plan installs</CardTitle>
          <CardDescription>Package {d.packages[d.package].title}, tier {d.tier}. {d.applied_at ? "Applied." : d.ready_to_apply ? "Every stage is locked." : "Lock every stage first."}</CardDescription></CardHeader>
        <CardContent><ToolList d={d} /></CardContent>
      </Card>
      <Estimate d={d} />
    </div>
  );
}
