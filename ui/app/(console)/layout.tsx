import { Shell } from "@/components/shell";
import { serverApi } from "@/lib/server";

export const dynamic = "force-dynamic";

export default async function ConsoleLayout({ children }: { children: React.ReactNode }) {
  const [me, state] = await Promise.all([serverApi("/ui/api/me"), serverApi("/ui/api/state")]);
  return <Shell me={me} cluster={state.cluster_name || "siem"}>{children}</Shell>;
}
