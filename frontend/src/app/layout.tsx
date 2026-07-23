import type { Metadata } from "next";
import "./globals.css";
import Link from "next/link";

export const metadata: Metadata = {
  title: "Centynel | AI Security Forensics",
  description: "DevSecOps Dashboard for automated code auditing",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen flex flex-col antialiased">
        <header className="border-b border-border bg-card">
          <div className="container mx-auto px-4 h-16 flex items-center justify-between">
            <Link href="/" className="flex items-center gap-2">
              <div className="w-8 h-8 rounded bg-primary flex items-center justify-center font-bold text-primary-foreground">
                C
              </div>
              <span className="font-bold text-xl tracking-tight">Centynel</span>
            </Link>
            <nav className="flex items-center gap-6 text-sm font-medium">
              <Link href="/" className="hover:text-primary transition-colors">New Scan</Link>
              <Link href="/scans" className="hover:text-primary transition-colors">History</Link>
              <Link href="/configs" className="hover:text-primary transition-colors">Configs</Link>
            </nav>
          </div>
        </header>
        <main className="flex-1 container mx-auto px-4 py-8">
          {children}
        </main>
        <footer className="border-t border-border/40 py-2">
          <div className="container mx-auto px-4 flex items-center justify-end gap-3">
            <span className="text-[11px] text-muted-foreground/60">
              v test antialucinacion
            </span>
            <span className="text-[11px] text-muted-foreground/40">·</span>
            <Link
              href="/about"
              className="text-[11px] text-muted-foreground/60 hover:text-muted-foreground transition-colors"
            >
              Acerca de
            </Link>
          </div>
        </footer>
      </body>
    </html>
  );
}
