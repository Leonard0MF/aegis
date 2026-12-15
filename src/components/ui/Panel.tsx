import type { ReactNode } from "react";

interface PanelProps {
  title?: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
  className?: string;
  id?: string;
  bodyClassName?: string;
  children: ReactNode;
}

/** Bloco padrão do console: borda de 1 px, sem sombra nem brilho; título compacto com divisória. */
export default function Panel({ title, subtitle, actions, className = "", id, bodyClassName = "", children }: PanelProps) {
  return (
    <section id={id} className={`rounded-lg border border-line bg-panel flex flex-col ${className}`}>
      {(title || actions) && (
        <header className="flex items-start justify-between gap-4 border-b border-line px-4 py-2.5">
          <div className="min-w-0">
            {title && <h2 className="text-[13px] font-semibold text-fg">{title}</h2>}
            {subtitle && <p className="text-xs text-dim mt-0.5">{subtitle}</p>}
          </div>
          {actions && <div className="shrink-0">{actions}</div>}
        </header>
      )}
      <div className={`px-4 py-3 flex-1 min-h-0 ${bodyClassName}`}>{children}</div>
    </section>
  );
}
