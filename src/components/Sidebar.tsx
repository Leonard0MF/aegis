"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  type LucideIcon,
  LayoutDashboard,
  Activity,
  BarChart3,
  Boxes,
  Settings,
} from "lucide-react";

type NavItem = {
  label: string;
  href: string;
  icon: LucideIcon;
};

const navItems: NavItem[] = [
  { label: "Visão geral", href: "/", icon: LayoutDashboard },
  { label: "Ameaças", href: "/threat-feed", icon: Activity },
  { label: "Análises", href: "/analytics", icon: BarChart3 },
  { label: "Ativos", href: "/assets", icon: Boxes },
  { label: "Configurações", href: "/settings", icon: Settings },
];

export default function Sidebar({ className = "" }: { className?: string }) {
  const pathname = usePathname();

  return (
    <aside className={`w-full lg:w-52 shrink-0 lg:h-dvh border-b lg:border-b-0 lg:border-r border-line bg-canvas px-3 pt-3 pb-2 lg:py-5 flex flex-col gap-3 lg:gap-6 select-none ${className}`}>
      <Link href="/" className="px-2.5 text-[13px] font-semibold tracking-[0.18em] text-fg">
        AEGIS
      </Link>

      <nav aria-label="Seções" className="no-scrollbar -mx-3 px-3 lg:mx-0 lg:px-0 flex lg:flex-col gap-0.5 overflow-x-auto">
        {navItems.map(({ label, href, icon: Icon }) => {
          const active = pathname === href;
          return (
            <Link
              key={href}
              href={href}
              aria-current={active ? "page" : undefined}
              className={`flex shrink-0 items-center gap-2.5 rounded-md px-2.5 py-1.5 text-[13px] whitespace-nowrap transition-colors ${
                active ? "bg-panel-2 text-fg" : "text-muted hover:text-fg hover:bg-panel"
              }`}
            >
              <Icon size={15} strokeWidth={1.75} className={active ? "text-fg" : "text-dim"} aria-hidden="true" />
              {label}
            </Link>
          );
        })}
      </nav>

      <div className="mt-auto hidden lg:block px-2.5 font-mono text-[11px] text-dim">v{process.env.NEXT_PUBLIC_APP_VERSION}</div>
    </aside>
  );
}
