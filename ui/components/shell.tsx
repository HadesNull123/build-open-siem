"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import * as React from "react";
import { Boxes, ClipboardList, FileText, LayoutDashboard, LogOut, Menu, Network, Server, ShieldCheck, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { ThemeToggle } from "@/components/theme-toggle";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

const NAV = [
  { href: "/", label: "Overview", icon: LayoutDashboard },
  { href: "/setup", label: "Setup wizard", icon: ClipboardList },
  { href: "/install", label: "Install nodes", icon: Server },
  { href: "/tools", label: "Tools", icon: Boxes },
  { href: "/map", label: "Topology map", icon: Network },
  { href: "/report", label: "Report", icon: FileText },
  { href: "/decommission", label: "Decommission", icon: Trash2, admin: true },
];

export function Shell({ me, cluster, children }: { me: { username: string; is_admin: boolean }; cluster: string; children: React.ReactNode }) {
  const path = usePathname();
  const [open, setOpen] = React.useState(false);
  const nav = NAV.filter((n) => !n.admin || me.is_admin);
  const links = (
    <nav className="flex flex-col gap-1">
      {nav.map((n) => {
        const active = n.href === "/" ? path === "/" : path.startsWith(n.href);
        return (
          <Link key={n.href} href={n.href} onClick={() => setOpen(false)}
            className={cn("flex items-center gap-3 rounded-md px-3 py-2 text-sm transition-colors",
              active ? "bg-primary/10 font-medium text-primary" : "text-muted-foreground hover:bg-accent hover:text-foreground")}>
            <n.icon className="size-4" />{n.label}
          </Link>
        );
      })}
    </nav>
  );
  async function logout() {
    await api("/ui/logout", "POST").catch(() => null);
    window.location.href = "/login";
  }
  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[240px_1fr]">
      <aside className="hidden border-r bg-card lg:flex lg:flex-col lg:gap-6 lg:p-4">
        <div className="flex items-center gap-2 px-2 pt-1">
          <ShieldCheck className="size-6 text-primary" />
          <div><div className="font-semibold leading-tight">Build Open SIEM</div>
            <div className="text-xs text-muted-foreground">cluster {cluster}</div></div>
        </div>
        {links}
        <div className="mt-auto space-y-2 border-t pt-3 text-sm">
          <div className="px-2 text-muted-foreground">{me.username} <span className="text-xs">({me.is_admin ? "admin" : "viewer"})</span></div>
          <div className="flex items-center gap-1"><ThemeToggle />
            <Button variant="ghost" size="sm" onClick={logout}><LogOut />Sign out</Button></div>
        </div>
      </aside>
      <header className="sticky top-0 z-30 flex items-center justify-between border-b bg-card/95 px-4 py-2 backdrop-blur lg:hidden">
        <div className="flex items-center gap-2"><ShieldCheck className="size-5 text-primary" /><span className="font-semibold">Build Open SIEM</span></div>
        <div className="flex items-center"><ThemeToggle />
          <Button variant="ghost" size="icon" aria-label="Menu" onClick={() => setOpen(!open)}><Menu /></Button></div>
      </header>
      {open ? <div className="border-b bg-card p-3 lg:hidden">{links}
        <Button variant="ghost" size="sm" className="mt-2" onClick={logout}><LogOut />Sign out</Button></div> : null}
      <main className="mx-auto w-full max-w-7xl p-4 sm:p-6 lg:p-8">{children}</main>
    </div>
  );
}

export function PageTitle({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <div className="mb-6 flex flex-col gap-1">
      <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
      {children ? <p className="max-w-3xl text-sm text-muted-foreground">{children}</p> : null}
    </div>
  );
}
