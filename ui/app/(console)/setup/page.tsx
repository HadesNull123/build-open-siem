import { Wizard } from "@/components/wizard";
import { serverApi } from "@/lib/server";

export default async function Page() {
  const [design, me, cat] = await Promise.all([serverApi("/ui/api/design"), serverApi("/ui/api/me"), serverApi("/ui/api/catalogue")]);
  return <Wizard initial={design} isAdmin={me.is_admin} catalogue={cat} />;
}
