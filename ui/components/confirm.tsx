"use client";
import * as React from "react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";

// Every install, batch, re-run, lock change, apply and wipe goes through this dialog first.
export function Confirm({
  open, onOpenChange, title, description, children, confirmLabel = "Confirm", destructive = false,
  typeToConfirm, onConfirm, busy,
}: {
  open: boolean; onOpenChange: (v: boolean) => void; title: string; description?: React.ReactNode;
  children?: React.ReactNode; confirmLabel?: string; destructive?: boolean; typeToConfirm?: string;
  onConfirm: () => void | Promise<void>; busy?: boolean;
}) {
  const [typed, setTyped] = React.useState("");
  React.useEffect(() => { if (!open) setTyped(""); }, [open]);
  const ok = !typeToConfirm || typed === typeToConfirm;
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          {description ? <DialogDescription>{description}</DialogDescription> : null}
        </DialogHeader>
        {children}
        {typeToConfirm ? (
          <div className="space-y-2">
            <p className="text-sm">Type <code className="rounded bg-muted px-1">{typeToConfirm}</code> to confirm.</p>
            <Input value={typed} onChange={(e) => setTyped(e.target.value)} autoFocus />
          </div>
        ) : null}
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant={destructive ? "destructive" : "default"} disabled={!ok || busy} onClick={() => onConfirm()}>
            {busy ? "Working..." : confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
