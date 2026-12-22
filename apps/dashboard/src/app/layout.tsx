import Link from 'next/link';
import type { ReactNode } from 'react';
import { LogoutButton } from '../components/LogoutButton';
import { fetchCurrentSession } from '../lib/session';
import './globals.css';

export const metadata = {
  title: 'Sentinel — Attack Reconstruction',
  description: 'Evidence-graded application and cloud attack reconstruction platform',
};

export default async function RootLayout({ children }: { children: ReactNode }): Promise<React.JSX.Element> {
  const session = await fetchCurrentSession();

  return (
    <html lang="en">
      <body suppressHydrationWarning>
        <header className="topbar">
          <div className="topbar-inner">
            <Link href="/" className="brand">
              Sentinel
            </Link>
            <nav className="nav" style={{ alignItems: 'center' }}>
              <Link href="/incidents" className="nav-link">
                Incidents
              </Link>
              <Link href="/" className="nav-link">
                Events
              </Link>
              {session !== null ? (
                <>
                  <span className="muted mono">{session.user.email}</span>
                  <span className="badge badge-low">{session.user.role}</span>
                  <LogoutButton />
                </>
              ) : (
                <Link href="/login" className="nav-link">
                  Sign in
                </Link>
              )}
            </nav>
          </div>
        </header>
        <div className="container">{children}</div>
      </body>
    </html>
  );
}
