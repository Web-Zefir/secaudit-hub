import { Button } from "../../components/ui/Button";
import { Modal } from "../../components/ui/Dialog";
import type { Project } from "../../types/models";
import styles from "./Project.module.scss";

interface PickProjectDialogProps {
  open: boolean;
  projects: Project[];
  modeLabel: string;
  onOpenChange: (open: boolean) => void;
  onPick: (projectId: string) => void;
  onCreate: () => void;
}

export function PickProjectDialog({ open, projects, modeLabel, onOpenChange, onPick, onCreate }: PickProjectDialogProps) {
  return (
    <Modal open={open} onOpenChange={onOpenChange} title={`Проект · ${modeLabel}`} compact>
      <div className={styles.stackCompact}>
        <p className={styles.note}>Выберите проект или создайте новый.</p>
        <div className={styles.pickList}>
          {projects.map((project) => (
            <button key={project.id} type="button" className={styles.pickItem} onClick={() => onPick(project.id)}>
              <span>{project.name}</span>
              <span className={styles.fileHint}>{project.language || "—"}</span>
            </button>
          ))}
        </div>
        <div className={styles.rowActions}>
          <Button onClick={onCreate}>Новый проект</Button>
          <Button variant="primary" disabled={projects.length === 0} onClick={() => projects[0] && onPick(projects[0].id)}>
            {projects[0] ? `Взять «${projects[0].name}»` : "Нет проектов"}
          </Button>
        </div>
      </div>
    </Modal>
  );
}
