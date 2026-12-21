import Link from 'next/link';
import type { ReactNode } from 'react';
import './globals.css';

export const metadata = {
  title: 'Sentinel — Attack Reconstruction',
  description: 'Evidence-graded application and cloud attack reconstruction platform',
};

export default function RootLayout({ children }: { children: ReactNode }): ReactNode {
  return (
    <html lang="en">
      <body suppressHydrationWarning>
        <header className="topbar">
          <div className="topbar-inner">
            <Link href="/" className="brand">
              Sentinel
            </Link>
            <nav className="nav">
              <Link href="/incidents" className="nav-link">
                Incidents
              </Link>
              <Link href="/" className="nav-link">
                Events
              </Link>
            </nav>
          </div>
        </header>
        <div className="container">{children}</div>
      </body>
    </html>
  );
}
