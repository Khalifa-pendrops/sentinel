'use client';

import { useState, type FormEvent } from 'react';
import { useRouter } from 'next/navigation';

export function LoginForm(): React.JSX.Element {
  const router = useRouter();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (loading) {
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const response = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      });

      const data = (await response.json()) as { error?: string };
      if (!response.ok) {
        setError(data.error ?? 'Sign in failed (HTTP ' + String(response.status) + ')');
        return;
      }

      router.push('/incidents');
      router.refresh();
    } catch {
      setError('Unable to reach login service. Verify apps/api is running.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
      <div>
        <label className="stat-label" htmlFor="login-email" style={{ display: 'block' }}>
          Email
        </label>
        <input
          id="login-email"
          type="email"
          required
          autoComplete="username"
          className="investigator-input"
          style={{ width: '100%', boxSizing: 'border-box' }}
          value={email}
          onChange={(e): void => {
            setEmail(e.target.value);
          }}
        />
      </div>

      <div>
        <label className="stat-label" htmlFor="login-password" style={{ display: 'block' }}>
          Password
        </label>
        <input
          id="login-password"
          type="password"
          required
          autoComplete="current-password"
          className="investigator-input"
          style={{ width: '100%', boxSizing: 'border-box' }}
          value={password}
          onChange={(e): void => {
            setPassword(e.target.value);
          }}
        />
      </div>

      {error !== null ? (
        <div className="gap-box" style={{ borderColor: '#7f1d2d', background: '#3b1219', color: '#ff8e9e', marginTop: 0 }}>
          {error}
        </div>
      ) : null}

      <button type="submit" className="investigator-button" disabled={loading}>
        {loading ? 'Signing in...' : 'Sign in'}
      </button>
    </form>
  );
}
