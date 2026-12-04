import { Link, Outlet, useNavigate } from "@tanstack/react-router";
import { useEffect } from "react";
import { useAuth } from "../../context/AuthContext";
import { Button } from "../ui/Button";
import styles from "./AppShell.module.scss";

export function AppShell() {
  const { user, loading, logout } = useAuth();
  const navigate = useNavigate();

  useEffect(() => {
    if (!loading && !user) {
      void navigate({ to: "/login" });
    }
  }, [loading, user, navigate]);

  return (
    <div className={styles.shell}>
      <aside className={styles.sidebar}>
        <div className={styles.brand}>
          <span className={styles.mark}>SA</span>
          <span className={styles.word}>SecAudit Hub</span>
        </div>
        <nav className={styles.nav}>
          <Link to="/" activeOptions={{ exact: true }} className={styles.item} activeProps={{ className: styles.active }}>
            Обзор
          </Link>
        </nav>
        <div className={styles.user}>
          {loading || !user ? <div className={styles.skeleton} /> : <div className={styles.email}>{user.email}</div>}
          <Button onClick={() => void logout()}>Выйти</Button>
        </div>
      </aside>
      <main className={styles.main}>{loading || !user ? <div className={styles.skeleton} /> : <Outlet />}</main>
    </div>
  );
}
