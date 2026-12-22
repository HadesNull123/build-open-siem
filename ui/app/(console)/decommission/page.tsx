import { Decommission } from "@/components/decommission";
import { serverApi } from "@/lib/server";

export default async function Page() {
  return <Decommission initial={await serverApi("/ui/api/decommission")} />;
}
