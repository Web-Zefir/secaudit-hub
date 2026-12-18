import { Button } from "../../components/ui/Button";
import { Modal } from "../../components/ui/Dialog";
import styles from "./Dashboard.module.scss";

interface DeleteProjectDialogProps {
  open: boolean;
  pending: boolean;
  error: string;
  projectName: string;
  onOpenChange: (open: boolean) => void;
  onConfirm: () => void;
}

export function DeleteProjectDialog({
  open,
  pending,
  error,
  projectName,
  onOpenChange,
  onConfirm,
}: DeleteProjectDialogProps) {
  return (
    <Modal open={open} onOpenChange={onOpenChange} title="Удалить проект" compact>
      <div className={styles.form}>
        <p className={styles.subtitle}>
          Удалить проект <strong>{projectName || "—"}</strong> вместе со всеми сканами и находками? Это действие нельзя
          отменить.
        </p>
        {error ? <div className={styles.error}>{error}</div> : null}
        <div className={styles.formActions}>
          <Button onClick={() => onOpenChange(false)} disabled={pending}>
            Отмена
          </Button>
          <Button variant="danger" onClick={onConfirm} disabled={pending}>
            {pending ? "Удаление…" : "Удалить навсегда"}
          </Button>
        </div>
      </div>
    </Modal>
  );
}
