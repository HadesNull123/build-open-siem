import { Installer } from "@/components/installer";
import { serverApi } from "@/lib/server";

export default async function Page() {
  const [opts, me, design] = await Promise.all([serverApi("/ui/api/export/options"), serverApi("/ui/api/me"), serverApi("/ui/api/design")]);
  const jobs = me.is_admin ? await serverApi("/ui/api/remote/jobs") : { jobs: [] };
  return <Installer opts={opts} isAdmin={me.is_admin} applied={!!design.applied_at} initialJobs={jobs.jobs} />;
}
