import { Overview } from "@/components/overview";
import { serverApi } from "@/lib/server";

export default async function Page() {
  const [state, events, cmd, design] = await Promise.all([
    serverApi("/ui/api/state"), serverApi("/ui/api/events?limit=200"), serverApi("/ui/api/install-command"),
    serverApi("/ui/api/design"),
  ]);
  return <Overview initial={state} initialEvents={events} cmd={cmd} applied={!!design.applied_at} />;
}
