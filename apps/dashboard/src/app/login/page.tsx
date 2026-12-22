import { LoginForm } from '../../components/LoginForm';

export default function LoginPage(): React.JSX.Element {
  return (
    <main style={{ maxWidth: '440px', margin: '48px auto' }}>
      <div className="card">
        <h1 className="page-title" style={{ marginBottom: '6px' }}>
          Sign in to Sentinel
        </h1>
        <p className="muted" style={{ marginTop: 0, marginBottom: '18px' }}>
          Dashboard credentials are separate from ingestion SDK API keys and enforce role-based access (
          <code>viewer</code>, <code>responder</code>, <code>admin</code>).
        </p>
        <LoginForm />
      </div>
    </main>
  );
}
