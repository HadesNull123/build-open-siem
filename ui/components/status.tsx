import { Badge } from "@/components/ui/badge";

const MAP: Record<string, ["success" | "warning" | "destructive" | "info" | "secondary", string]> = {
  healthy: ["success", "healthy"], installed: ["info", "installed"], installing: ["warning", "installing"],
  registered: ["warning", "registered"], unhealthy: ["destructive", "unhealthy"], failed: ["destructive", "failed"],
  COMPLETE: ["success", "complete"], VERIFYING: ["info", "verifying"], INSTALLING: ["warning", "installing"],
  WAITING: ["secondary", "waiting for nodes"], WAITING_NODES: ["warning", "waiting for nodes"], FAILED: ["destructive", "failed"],
  verified: ["success", "verified"], manual: ["info", "manual step"], pending: ["warning", "pending"],
  running: ["warning", "running"], queued: ["secondary", "queued"], done: ["success", "done"],
  existing: ["info", "existing"], planned: ["secondary", "planned"],
};

export function Status({ value }: { value: string }) {
  const [v, label] = MAP[value] || ["secondary", value];
  return <Badge variant={v}>{label}</Badge>;
}
