import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Trash2 } from "lucide-react";
import { useState, type KeyboardEvent } from "react";
import { errorMessage } from "../api/client";
import { projectsApi } from "../api/projects";
import { scansApi, type StartScanInput } from "../api/scans";
import { Button } from "../components/ui/Button";
import { DeleteProjectDialog } from "../features/dashboard/DeleteProjectDialog";
import { RenameProjectDialog } from "../features/dashboard/RenameProjectDialog";
import { LaunchScanDialog } from "../features/scans/LaunchScanDialog";
import styles from "../features/scans/Project.module.scss";
import { ScanStatusPill } from "../features/scans/ScanStatus";
import { formatDuration, formatWhenCompact, scannerLabel, targetLabel } from "../lib/format";
import type { ScanJob } from "../types/models";

function ModeBadge({ type }: { type: string }) {
  const cls =
    type === "FULL"
      ? styles.modeFull
      : type === "IAC"
        ? styles.modeIac
        : type === "SAST"
          ? styles.modeSast
          : styles.modeSca;
  return <span className={`${styles.modeBadge} ${cls}`}>{scannerLabel(type)}</span>;
}

function SevCounts({ scan }: { scan: ScanJob }) {
  const cell = (n: number, tone: string) => <span className={n > 0 ? tone : styles.sevZero}>{n}</span>;
  return (
    <span className={styles.sevCounts}>
      {cell(scan.criticalCount, styles.sevCritical)}/{cell(scan.highCount, styles.sevHigh)}/
      {cell(scan.mediumCount, styles.sevMedium)}/{cell(scan.lowCount, styles.sevLow)}
    </span>
  );
}

export function ProjectPage() {
  const { projectId } = useParams({ from: "/app/projects/$projectId" });
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [renameOpen, setRenameOpen] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [error, setError] = useState("");
  const [renameError, setRenameError] = useState("");
  const [deleteError, setDeleteError] = useState("");
  const [launchMode, setLaunchMode] = useState<"SCA" | "IAC" | "SAST" | "FULL">("SCA");

  const project = useQuery({
    queryKey: ["project", projectId],
    queryFn: () => projectsApi.get(projectId),
  });
  const scans = useQuery({
    queryKey: ["scans", projectId],
    queryFn: () => scansApi.list(projectId),
    refetchInterval: (query) => {
      const items = query.state.data;
      if (items?.some((item) => item.status === "PENDING" || item.status === "RUNNING")) return 1200;
      return false;
    },
  });
  const rename = useMutation({
    mutationFn: (name: string) => projectsApi.rename(projectId, name),
    onSuccess: async () => {
      setRenameOpen(false);
      setRenameError("");
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["project", projectId] }),
        queryClient.invalidateQueries({ queryKey: ["dashboard"] }),
        queryClient.invalidateQueries({ queryKey: ["projects"] }),
      ]);
    },
    onError: (err) => setRenameError(errorMessage(err)),
  });
  const remove = useMutation({
    mutationFn: () => projectsApi.remove(projectId),
    onSuccess: () => {
      setDeleteOpen(false);
      queryClient.removeQueries({ queryKey: ["project", projectId] });
      queryClient.removeQueries({ queryKey: ["scans", projectId] });
      queryClient.removeQueries({ queryKey: ["dashboard"] });
      queryClient.removeQueries({ queryKey: ["projects"] });
      void navigate({ to: "/" });
    },
    onError: (err) => setDeleteError(errorMessage(err)),
  });
  const start = useMutation({
    mutationFn: (input: StartScanInput) => scansApi.create(projectId, input),
    onSuccess: async (job) => {
      setOpen(false);
      setError("");
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["scans", projectId] }),
        queryClient.invalidateQueries({ queryKey: ["dashboard"] }),
        queryClient.invalidateQueries({ queryKey: ["project", projectId] }),
      ]);
      void navigate({ to: "/scans/$scanId", params: { scanId: job.id } });
    },
    onError: (err) => setError(errorMessage(err)),
  });

  function openScan(scanId: string) {
    void navigate({ to: "/scans/$scanId", params: { scanId } });
  }

  function onRowKey(event: KeyboardEvent<HTMLTableRowElement>, scanId: string) {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      openScan(scanId);
    }
  }

  return (
    <section>
      <nav className={styles.crumbs}>
        <Link to="/">Обзор</Link>
        <span>/</span>
        <span>{project.data?.name ?? "Проект"}</span>
      </nav>
      <header className={styles.header}>
        <div>
          <h1 className={styles.title}>{project.data?.name ?? "Проект"}</h1>
          <p className={styles.meta}>
            {project.data?.language ?? ""} · {project.data?.description || "Без описания"}
          </p>
        </div>
        <div className={styles.actions}>
          <Button onClick={() => setRenameOpen(true)}>
            <Pencil size={14} />
            Переименовать
          </Button>
          <Button
            onClick={() => {
              setDeleteError("");
              setDeleteOpen(true);
            }}
          >
            <Trash2 size={14} />
            Удалить проект
          </Button>
          <Button
            variant="primary"
            onClick={() => {
              setLaunchMode("SCA");
              setOpen(true);
            }}
          >
            Запустить проверку
          </Button>
        </div>
      </header>
      <div className={styles.panel}>
        {scans.isLoading ? <div className={styles.empty}>Загрузка истории…</div> : null}
        {scans.data && scans.data.length === 0 ? <div className={styles.empty}>Сканов пока нет.</div> : null}
        {scans.data && scans.data.length > 0 ? (
          <div className={styles.tableWrap}>
            <table className={styles.table}>
              <thead>
                <tr>
                  <th>Старт</th>
                  <th>Режим</th>
                  <th>Источник</th>
                  <th>Статус</th>
                  <th>Балл</th>
                  <th className={styles.nowrap}>C / H / M / L</th>
                  <th>Файлы</th>
                  <th>Время</th>
                </tr>
              </thead>
              <tbody>
                {scans.data.map((scan) => {
                  const when = formatWhenCompact(scan.createdAt);
                  return (
                    <tr
                      key={scan.id}
                      className={styles.scanRow}
                      tabIndex={0}
                      role="link"
                      onClick={() => openScan(scan.id)}
                      onKeyDown={(event) => onRowKey(event, scan.id)}
                    >
                      <td className={styles.whenCell}>
                        <div className={styles.whenDate}>{when.date}</div>
                        <div className={styles.whenTime}>{when.time}</div>
                      </td>
                      <td>
                        <ModeBadge type={scan.scannerType} />
                      </td>
                      <td>
                        <div>{targetLabel(scan.targetSource)}</div>
                        <div className={styles.mono}>{scan.targetRef}</div>
                      </td>
                      <td>
                        <ScanStatusPill status={scan.status} />
                      </td>
                      <td>{scan.status === "COMPLETED" ? scan.securityScore : "—"}</td>
                      <td className={styles.nowrap}>
                        <SevCounts scan={scan} />
                      </td>
                      <td>{scan.filesScanned}</td>
                      <td>{formatDuration(scan.durationMs)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : null}
      </div>
      <LaunchScanDialog
        open={open}
        pending={start.isPending}
        error={error}
        initialMode={launchMode}
        onOpenChange={setOpen}
        onStart={(input) => start.mutate(input)}
      />
      <RenameProjectDialog
        open={renameOpen}
        pending={rename.isPending}
        error={renameError}
        currentName={project.data?.name ?? ""}
        onOpenChange={setRenameOpen}
        onSubmit={(name) => rename.mutate(name)}
      />
      <DeleteProjectDialog
        open={deleteOpen}
        pending={remove.isPending}
        error={deleteError}
        projectName={project.data?.name ?? ""}
        onOpenChange={setDeleteOpen}
        onConfirm={() => remove.mutate()}
      />
    </section>
  );
}
