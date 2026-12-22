import { requirePermission } from "@/src/lib/auth";
import { can } from "@/src/lib/permissions";
import { getInstanceMode } from "@/src/lib/instance-sync";
import { listConfigVariables } from "@/src/lib/models/config-variables";
import VariablesClient from "./VariablesClient";

export const metadata = { title: "Variables and secrets" };

export default async function VariablesPage() {
  const { access } = await requirePermission("settings:read");
  const [variables, mode] = await Promise.all([
    listConfigVariables(),
    getInstanceMode(),
  ]);

  return (
    <VariablesClient
      variables={variables}
      canWriteSettings={can(access, "settings:write")}
      isAdmin={access.isAdmin}
      isSlave={mode === "slave"}
    />
  );
}
