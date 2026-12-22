import { TopologyMap } from "@/components/topology";
import { serverApi } from "@/lib/server";

export default async function Page() {
  return <TopologyMap initial={await serverApi("/ui/api/topology")} />;
}
