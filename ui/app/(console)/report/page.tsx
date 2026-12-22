import { Download } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { PageTitle } from "@/components/shell";

export default function Page() {
  return (
    <>
      <PageTitle title="Deployment report">Generated from the live state: machines, roles, versions, connections, integrations, hardening scores and the topology map. It contains no password, key or token.</PageTitle>
      <div className="mb-4 flex flex-wrap gap-2">
        <Button asChild variant="outline"><a href="/ui/api/report.md"><Download />Markdown</a></Button>
        <Button asChild variant="outline"><a href="/ui/api/report.html" target="_blank" rel="noreferrer"><Download />HTML</a></Button>
        <Button asChild variant="outline"><a href="/ui/api/topology.svg" download><Download />Map (SVG)</a></Button>
      </div>
      <Card className="overflow-hidden"><CardContent className="p-0">
        <iframe src="/ui/api/report.html" title="Deployment report" sandbox="" className="h-[75vh] w-full bg-white" />
      </CardContent></Card>
    </>
  );
}
