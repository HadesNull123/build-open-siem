"use client";
import * as React from "react";
import { CheckCircle2, CircleDashed, Download, KeyRound, Trash2, XCircle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { Confirm } from "@/components/confirm";
import { PageTitle } from "@/components/shell";
import { api, download } from "@/lib/api";

export function Decommission({ initial }: { initial: any }) {
  const [d, setD] = React.useState(initial);
  const [pp, setPp] = React.useState("");
  const [err, setErr] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [dlg, setDlg] = React.useState<null | "package" | "bao" | "wipe">(null);
  const [done, setDone] = React.useState("");
  const refresh = async () => setD(await api("/ui/api/decommission"));
  async function run(f: () => Promise<void>) { setBusy(true); setErr(""); try { await f(); await refresh(); setDlg(null); } catch (e: any) { setErr(e.message); } finally { setBusy(false); } }
  if (done) return (<><PageTitle title="Decommission" /><Card><CardContent className="space-y-2 p-6 text-sm"><CheckCircle2 className="size-6 text-success" /><p>{done}</p></CardContent></Card></>);
  return (
    <>
      <PageTitle title="Decommission the bootstrap server">The cluster runs without this server. Hand the secrets and the CA key over, keep the package offline, then wipe this server and delete its machine.</PageTitle>
      <div className="grid gap-6 lg:grid-cols-[1fr_380px]">
        <Card>
          <CardHeader><CardTitle>Before you delete it</CardTitle><CardDescription>Every required check must pass.</CardDescription></CardHeader>
          <CardContent className="space-y-2">
            {d.checks.map((c: any) => (
              <div key={c.id} className="flex items-start gap-3 rounded-md border p-3">
                {c.ok ? <CheckCircle2 className="mt-0.5 size-5 text-success" /> : c.required ? <XCircle className="mt-0.5 size-5 text-destructive" /> : <CircleDashed className="mt-0.5 size-5 text-muted-foreground" />}
                <div><div className="text-sm font-medium">{c.label}</div>{c.detail ? <div className="text-xs text-muted-foreground">{c.detail}</div> : null}</div>
              </div>))}
            <Button variant="outline" size="sm" onClick={refresh}>Check again</Button>
          </CardContent>
        </Card>
        <div className="space-y-4">
          <Card><CardHeader><CardTitle className="text-base">1. Encrypted handover package</CardTitle>
            <CardDescription>Every secret, the CA key, the inventory, the report and the map, encrypted with AES-256 (openssl compatible).</CardDescription></CardHeader>
            <CardContent><Button onClick={() => setDlg("package")}><Download />Download the package</Button></CardContent></Card>
          <Card><CardHeader><CardTitle className="text-base">2. Copy to OpenBao</CardTitle>
            <CardDescription>{d.openbao ? `${d.openbao.addr}, under ${d.openbao.mount}/siem/` : "No OpenBao in the plan: the package is the only copy."}</CardDescription></CardHeader>
            <CardContent><Button variant="outline" disabled={!d.openbao} onClick={() => setDlg("bao")}><KeyRound />Copy secrets and CA key</Button></CardContent></Card>
          <Card className="border-destructive/40"><CardHeader><CardTitle className="text-base">3. Wipe this server</CardTitle>
            <CardDescription>Overwrites and deletes the data, then stops. Then remove the container and the machine.</CardDescription></CardHeader>
            <CardContent><Button variant="destructive" disabled={!d.ready} onClick={() => setDlg("wipe")}><Trash2 />Wipe</Button></CardContent></Card>
          {err ? <p className="text-sm text-destructive">{err}</p> : null}
        </div>
      </div>
      <Confirm open={dlg === "package"} onOpenChange={(v) => !v && setDlg(null)} busy={busy} title="Download the handover package?" confirmLabel="Download"
        description="Choose a passphrase of at least 16 characters. It is not stored anywhere: without it the package cannot be opened."
        onConfirm={() => run(async () => { await download("/ui/api/decommission/package", { passphrase: pp }, "siem-handover.tar.gz.enc"); setPp(""); })}>
        <div className="space-y-1"><Label>Package passphrase</Label><Input type="password" autoComplete="new-password" value={pp} onChange={(e) => setPp(e.target.value)} /></div>
        {pp && pp.length < 16 ? <p className="text-xs text-destructive">At least 16 characters.</p> : null}
      </Confirm>
      <Confirm open={dlg === "bao"} onOpenChange={(v) => !v && setDlg(null)} busy={busy} title="Copy every secret and the CA key to OpenBao?" confirmLabel="Copy"
        description={d.openbao ? `They are written to ${d.openbao.addr} under ${d.openbao.mount}/siem/ and read back once.` : ""}
        onConfirm={() => run(async () => { await api("/ui/api/decommission/openbao", "POST", { confirm: true }); })} />
      <Confirm open={dlg === "wipe"} onOpenChange={(v) => !v && setDlg(null)} busy={busy} destructive title="Wipe the bootstrap server for good?" confirmLabel="Wipe"
        typeToConfirm={d.cluster_name} description="Its data is overwritten and deleted and it stops. The cluster keeps running; the bootstrap server cannot be used again."
        onConfirm={() => run(async () => { const r = await api("/ui/api/decommission/wipe", "POST", { confirm: true, cluster_name: d.cluster_name }); setDone(r.next); })} />
    </>
  );
}
