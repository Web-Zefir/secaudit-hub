import { useEffect, useState, type FormEvent } from "react";
import { Button } from "../../components/ui/Button";
import { Modal } from "../../components/ui/Dialog";
import { Field, TextInput } from "../../components/ui/Field";
import styles from "./Dashboard.module.scss";

interface RenameProjectDialogProps {
  open: boolean;
  pending: boolean;
  error: string;
  currentName: string;
  onOpenChange: (open: boolean) => void;
  onSubmit: (name: string) => void;
}

export function RenameProjectDialog({
  open,
  pending,
  error,
  currentName,
  onOpenChange,
  onSubmit,
}: RenameProjectDialogProps) {
  const [name, setName] = useState(currentName);

  useEffect(() => {
    if (open) setName(currentName);
  }, [open, currentName]);

  function submit(event: FormEvent) {
    event.preventDefault();
    onSubmit(name.trim());
  }

  return (
    <Modal open={open} onOpenChange={onOpenChange} title="Переименовать проект">
      <form className={styles.form} onSubmit={submit}>
        <Field label="Новое название">
          <TextInput value={name} onChange={(event) => setName(event.target.value)} required minLength={2} maxLength={80} />
        </Field>
        {error ? <div className={styles.error}>{error}</div> : null}
        <Button variant="primary" type="submit" disabled={pending || name.trim().length < 2}>
          Сохранить
        </Button>
      </form>
    </Modal>
  );
}
