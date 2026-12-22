import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PageTitle } from "@/components/shell";
import { serverApi } from "@/lib/server";

export default async function Page() {
  const [cat, design] = await Promise.all([serverApi("/ui/api/catalogue"), serverApi("/ui/api/design")]);
  const inPlan = new Map<string, any>(design.tools.flatMap((g: any) => g.tools.map((t: any) => [t.id, t])));
  return (
    <>
      <PageTitle title="Tools">Every tool the installer can deploy, by category. Minimal marks the smallest complete SIEM; the badge on the right shows what the current plan does with it.</PageTitle>
      <div className="grid gap-4 lg:grid-cols-2">
        {cat.groups.map((g: any) => (
          <Card key={g.id}>
            <CardHeader className="pb-2"><CardTitle className="text-base">{g.title}</CardTitle></CardHeader>
            <CardContent className="divide-y p-0">
              {g.tools.map((t: any) => {
                const p = inPlan.get(t.id);
                return (
                  <div key={t.id} className="flex items-start justify-between gap-3 px-5 py-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2 font-medium">{t.label}
                        {t.minimal ? <Badge variant="secondary">Minimal</Badge> : null}
                        {t.host_role ? <Badge variant="outline">on your hosts</Badge> : null}</div>
                      <div className="text-sm text-muted-foreground">{t.desc}</div>
                      {t.why ? <div className="text-xs text-muted-foreground">Why in Minimal: {t.why}</div> : null}
                      {t.needs_you ? <div className="text-xs text-warning">Needs {t.needs_you}</div> : null}
                    </div>
                    {p ? <Badge variant={p.mode === "existing" ? "info" : "success"}>{p.mode === "install" ? `x${p.count}` : p.mode === "existing" ? "existing" : "on hosts"}</Badge>
                      : <Badge variant="outline">not in plan</Badge>}
                  </div>);
              })}
            </CardContent>
          </Card>))}
      </div>
    </>
  );
}
