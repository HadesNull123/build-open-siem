import { cookies } from "next/headers";
import { redirect } from "next/navigation";

// Server-side rendering: the Next.js server reads the API of the bootstrap server on the loopback interface,
// forwarding the visitor's session cookie. The TLS certificate is verified with the cluster CA
// (NODE_EXTRA_CA_CERTS points at it in the container).
const API = process.env.SIEM_API_URL || "https://127.0.0.1:8443";

export async function serverApi<T = any>(path: string): Promise<T> {
  const jar = await cookies();
  const session = jar.get("siem_session")?.value;
  if (!session) redirect("/login");
  const r = await fetch(API + path, {
    headers: { Cookie: `siem_session=${session}`, Accept: "application/json" },
    cache: "no-store",
  });
  if (r.status === 401) redirect("/login");
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
  return r.json();
}
