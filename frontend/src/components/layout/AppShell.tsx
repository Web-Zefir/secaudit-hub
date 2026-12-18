import { Link, Outlet, useNavigate } from "@tanstack/react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Boxes, Code2, Layers, LayoutDashboard, LogOut, PanelLeftClose, PanelLeftOpen, Shield } from "lucide-react";
import { useEffect, useState } from "react";
import { errorMessage } from "../../api/client";
import { projectsApi, type CreateProjectInput } from "../../api/projects";
import { scansApi, type StartScanInput } from "../../api/scans";
import { useAuth } from "../../context/AuthContext";
import { CreateProjectDialog } from "../../features/dashboard/CreateProjectDialog";
import { LaunchScanDialog } from "../../features/scans/LaunchScanDialog";
import { PickProjectDialog } from "../../features/scans/PickProjectDialog";
import { scannerLabel } from "../../lib/format";
import type { ScannerType } from "../../types/models";
import { Button } from "../ui/Button";
import styles from "./AppShell.module.scss";

const LAUNCH_MODES: Array<{ id: ScannerType; label: string; icon: typeof Shield }> = [
  { id: "SCA", label: "SCA", icon: Boxes },
  { id: "IAC", label: "IaC", icon: Layers },
  { id: "SAST", label: "SAST", icon: Code2 },
  { id: "FULL", label: "Полный аудит", icon: Shield },
];

const SIDEBAR_KEY = "secaudit.sidebar.collapsed";

export function AppShell() {
  const { user, loading, logout } = useAuth();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [collapsed, setCollapsed] = useState(() => {
    try {
      return localStorage.getItem(SIDEBAR_KEY) === "1";
    } catch {
      return false;
    }
  });
  const [mode, setMode] = useState<ScannerType>("SCA");
  const [projectId, setProjectId] = useState<string | null>(null);
  const [pickOpen, setPickOpen] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);
  const [launchOpen, setLaunchOpen] = useState(false);
  const [createError, setCreateError] = useState("");
  const [launchError, setLaunchError] = useState("");

  const projects = useQuery({
    queryKey: ["projects"],
    queryFn: () => projectsApi.list(),
    enabled: Boolean(user),
  });

  const create = useMutation({
    mutationFn: (input: CreateProjectInput) => projectsApi.create(input),
    onSuccess: async (project) => {
      setCreateOpen(false);
      setCreateError("");
      await queryClient.invalidateQueries({ queryKey: ["projects"] });
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      setProjectId(project.id);
      setLaunchOpen(true);
    },
    onError: (err) => setCreateError(errorMessage(err)),
  });

  const start = useMutation({
    mutationFn: (input: StartScanInput) => {
      if (!projectId) throw new Error("project required");
      return scansApi.create(projectId, input);
    },
    onSuccess: async (job) => {
      setLaunchOpen(false);
      setLaunchError("");
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["scans", projectId] }),
        queryClient.invalidateQueries({ queryKey: ["dashboard"] }),
        queryClient.invalidateQueries({ queryKey: ["project", projectId] }),
        queryClient.invalidateQueries({ queryKey: ["projects"] }),
      ]);
      void navigate({ to: "/scans/$scanId", params: { scanId: job.id } });
    },
    onError: (err) => setLaunchError(errorMessage(err)),
  });

  useEffect(() => {
    if (!loading && !user) {
      void navigate({ to: "/login" });
    }
  }, [loading, user, navigate]);

  function toggleSidebar() {
    setCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem(SIDEBAR_KEY, next ? "1" : "0");
      } catch {
        /* ignore */
      }
      return next;
    });
  }

  function beginLaunch(next: ScannerType) {
    setMode(next);
    setLaunchError("");
    const list = projects.data ?? [];
    if (list.length === 0) {
      setCreateOpen(true);
      return;
    }
    setPickOpen(true);
  }

  return (
    <div className={`${styles.shell} ${collapsed ? styles.shellCollapsed : ""}`}>
      <aside className={`${styles.sidebar} ${collapsed ? styles.sidebarCollapsed : ""}`}>
        <div className={styles.brandRow}>
          {!collapsed ? (
            <div className={styles.brand}>
              <span className={styles.mark}>SE</span>
              <span className={styles.word}>SECa</span>
            </div>
          ) : null}
          <button
            type="button"
            className={styles.collapseBtn}
            onClick={toggleSidebar}
            title={collapsed ? "Развернуть меню" : "Свернуть меню"}
            aria-label={collapsed ? "Развернуть меню" : "Свернуть меню"}
          >
            {collapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
          </button>
        </div>
        <nav className={styles.nav}>
          <Link
            to="/"
            activeOptions={{ exact: true }}
            className={styles.item}
            activeProps={{ className: styles.active }}
            title="Обзор"
          >
            <LayoutDashboard size={16} />
            {!collapsed ? <span>Обзор</span> : null}
          </Link>
        </nav>
        <div className={styles.launchBlock}>
          {!collapsed ? <div className={styles.launchLabel}>Сканирование</div> : null}
          <div className={styles.launchList}>
            {LAUNCH_MODES.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={styles.launchBtn}
                  onClick={() => beginLaunch(item.id)}
                  title={item.label}
                  aria-label={item.label}
                >
                  <Icon size={16} />
                  {!collapsed ? <span>{item.label}</span> : null}
                </button>
              );
            })}
          </div>
        </div>
        <div className={styles.user}>
          {loading || !user ? (
            <div className={styles.skeleton} />
          ) : !collapsed ? (
            <div className={styles.email} title={user.email}>
              {user.email}
            </div>
          ) : null}
          <Button onClick={() => void logout()} title="Выйти" aria-label="Выйти">
            {collapsed ? <LogOut size={16} /> : "Выйти"}
          </Button>
        </div>
      </aside>
      <main className={styles.main}>{loading || !user ? <div className={styles.skeleton} /> : <Outlet />}</main>

      <PickProjectDialog
        open={pickOpen}
        projects={projects.data ?? []}
        modeLabel={scannerLabel(mode)}
        onOpenChange={setPickOpen}
        onPick={(id) => {
          setProjectId(id);
          setPickOpen(false);
          setLaunchOpen(true);
        }}
        onCreate={() => {
          setPickOpen(false);
          setCreateOpen(true);
        }}
      />
      <CreateProjectDialog
        open={createOpen}
        pending={create.isPending}
        error={createError}
        onOpenChange={setCreateOpen}
        onSubmit={(input) => create.mutate(input)}
      />
      <LaunchScanDialog
        open={launchOpen}
        pending={start.isPending}
        error={launchError}
        initialMode={mode}
        lockMode
        onOpenChange={setLaunchOpen}
        onStart={(input) => start.mutate(input)}
      />
    </div>
  );
}
