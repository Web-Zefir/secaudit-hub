import { useNavigate } from "@tanstack/react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil } from "lucide-react";
import { useState, type KeyboardEvent, type MouseEvent } from "react";
import { errorMessage } from "../api/client";
import { projectsApi, type CreateProjectInput } from "../api/projects";
import { Button } from "../components/ui/Button";
import { CreateProjectDialog } from "../features/dashboard/CreateProjectDialog";
import { RenameProjectDialog } from "../features/dashboard/RenameProjectDialog";
import styles from "../features/dashboard/Dashboard.module.scss";
import { formatScore, formatWhen } from "../lib/format";
import type { Project } from "../types/models";

export function DashboardPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [error, setError] = useState("");
  const [renameError, setRenameError] = useState("");
  const [renaming, setRenaming] = useState<Project | null>(null);
  const dashboard = useQuery({
    queryKey: ["dashboard"],
    queryFn: () => projectsApi.dashboard(),
  });
  const create = useMutation({
    mutationFn: (input: CreateProjectInput) => projectsApi.create(input),
    onSuccess: async () => {
      setOpen(false);
      setError("");
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      await queryClient.invalidateQueries({ queryKey: ["projects"] });
    },
    onError: (err) => setError(errorMessage(err)),
  });
  const rename = useMutation({
    mutationFn: (input: { id: string; name: string }) => projectsApi.rename(input.id, input.name),
    onSuccess: async (project) => {
      setRenaming(null);
      setRenameError("");
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      await queryClient.invalidateQueries({ queryKey: ["projects"] });
      await queryClient.invalidateQueries({ queryKey: ["project", project.id] });
    },
    onError: (err) => setRenameError(errorMessage(err)),
  });

  const data = dashboard.data;
  const maxCategory = Math.max(1, ...(data?.categories.map((item) => item.count) ?? [1]));

  function openProject(projectId: string) {
    void navigate({ to: "/projects/$projectId", params: { projectId } });
  }

  function onRowKey(event: KeyboardEvent<HTMLTableRowElement>, projectId: string) {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      openProject(projectId);
    }
  }

  function startRename(event: MouseEvent, project: Project) {
    event.stopPropagation();
    setRenameError("");
    setRenaming(project);
  }

  return (
    <section>
      <header className={styles.header}>
        <div>
          <h1 className={styles.title}>Обзор</h1>
          <p className={styles.subtitle}>Сводка по проектам и открытым находкам SCA, IaC и SAST</p>
        </div>
        <Button variant="primary" onClick={() => setOpen(true)}>
          Новый проект
        </Button>
      </header>
      <div className={styles.metrics}>
        <article className={styles.metric}>
          <div className={styles.label}>Средний балл</div>
          <div className={styles.value}>{data ? formatScore(data.averageScore) : "…"}</div>
        </article>
        <article className={styles.metric}>
          <div className={styles.label}>Проекты</div>
          <div className={styles.value}>{data?.projectCount ?? "…"}</div>
        </article>
        <article className={styles.metric}>
          <div className={styles.label}>Открытые CRITICAL</div>
          <div className={`${styles.value} ${styles.danger}`}>{data?.openCritical ?? "…"}</div>
        </article>
        <article className={styles.metric}>
          <div className={styles.label}>Открытые HIGH</div>
          <div className={styles.value}>{data?.openHigh ?? "…"}</div>
        </article>
      </div>
      <div className={styles.layout}>
        <div className={styles.panel}>
          <div className={styles.panelHead}>Проекты</div>
          {dashboard.isLoading ? <div className={styles.empty}>Загрузка…</div> : null}
          {data && data.projects.length === 0 ? (
            <div className={styles.empty}>Проектов пока нет. Создайте первый и запустите проверку зависимостей.</div>
          ) : null}
          {data && data.projects.length > 0 ? (
            <table className={styles.table}>
              <thead>
                <tr>
                  <th>Проект</th>
                  <th>Язык</th>
                  <th>Балл</th>
                  <th>Последний скан</th>
                  <th>Действия</th>
                </tr>
              </thead>
              <tbody>
                {data.projects.map((project) => (
                  <tr
                    key={project.id}
                    className={styles.row}
                    tabIndex={0}
                    role="link"
                    aria-label={`Открыть проект ${project.name}`}
                    onClick={() => openProject(project.id)}
                    onKeyDown={(event) => onRowKey(event, project.id)}
                  >
                    <td>
                      <div className={styles.name}>{project.name}</div>
                      <div className={styles.meta}>{project.slug}</div>
                    </td>
                    <td>{project.language}</td>
                    <td>{formatScore(project.lastSecurityScore)}</td>
                    <td>{formatWhen(project.lastScanAt)}</td>
                    <td>
                      <Button
                        aria-label={`Переименовать ${project.name}`}
                        onClick={(event) => startRename(event, project)}
                      >
                        <Pencil size={14} />
                        Переименовать
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : null}
        </div>
        <aside className={styles.panel}>
          <div className={styles.panelHead}>Категории находок</div>
          {data && data.categories.length === 0 ? <div className={styles.empty}>Нет открытых находок.</div> : null}
          <div className={styles.bars}>
            {data?.categories.map((item) => (
              <div key={item.category}>
                <div className={styles.barRow}>
                  <span className={styles.barLabel}>{item.category}</span>
                  <span>{item.count}</span>
                </div>
                <svg className={styles.trackSvg} viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true">
                  <rect className={styles.trackBg} width={100} height={4} />
                  <rect className={styles.fill} width={Math.max(4, (item.count / maxCategory) * 100)} height={4} />
                </svg>
              </div>
            ))}
          </div>
        </aside>
      </div>
      <CreateProjectDialog
        open={open}
        pending={create.isPending}
        error={error}
        onOpenChange={setOpen}
        onSubmit={(input) => create.mutate(input)}
      />
      <RenameProjectDialog
        open={Boolean(renaming)}
        pending={rename.isPending}
        error={renameError}
        currentName={renaming?.name ?? ""}
        onOpenChange={(next) => {
          if (!next) setRenaming(null);
        }}
        onSubmit={(name) => {
          if (renaming) rename.mutate({ id: renaming.id, name });
        }}
      />
    </section>
  );
}
