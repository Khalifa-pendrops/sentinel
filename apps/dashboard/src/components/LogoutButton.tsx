'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';

export function LogoutButton(): React.JSX.Element {
  const router = useRouter();
  const [loading, setLoading] = useState(false);

  async function handleLogout(): Promise<void> {
    setLoading(true);
    try {
      await fetch('/api/auth/logout', { method: 'POST' });
      router.push('/login');
      router.refresh();
    } finally {
      setLoading(false);
    }
  }

  return (
    <button
      type="button"
      className="prompt-chip"
      disabled={loading}
      onClick={(): void => {
        void handleLogout();
      }}
    >
      {loading ? 'Signing out...' : 'Sign out'}
    </button>
  );
}
