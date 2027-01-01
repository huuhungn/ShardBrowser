import { useState } from "react";
import { Button } from "@proxyshard/shardx-ui-kit";
import { DownloadIcon } from "../../../shared/icons";
import { useT } from "../../../shared/i18n";
import { ProfileImportDialog } from "./ProfileImportDialog";

export function ImportProfilesButton() {
  const t = useT();
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button
        variant="neutral"
        mode="stroke"
        size="small"
        leftIcon={<DownloadIcon className="size-4" />}
        onClick={() => setOpen(true)}
        title={t("profileImport.hint")}
      >
        {t("common.import")}
      </Button>
      {open && <ProfileImportDialog onClose={() => setOpen(false)} />}
    </>
  );
}
