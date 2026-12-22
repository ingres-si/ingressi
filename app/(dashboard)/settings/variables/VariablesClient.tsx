"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Check, Copy, KeyRound, Lock, Pencil, Plus, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { Banner } from "@/components/ui/Banner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { PageHeader } from "@/components/ui/PageHeader";
import { SectionCard } from "@/components/ui/SectionCard";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import type { ConfigVariableView } from "@/src/lib/models/config-variables";

export type VariablesClientProps = {
  variables: ConfigVariableView[];
  canWriteSettings: boolean;
  isAdmin: boolean;
  isSlave: boolean;
};

type EditorState = {
  mode: "create" | "edit";
  existing: ConfigVariableView | null;
};

function placeholderOf(entry: Pick<ConfigVariableView, "name" | "isSecret">): string {
  return `{{${entry.isSecret ? "secret" : "var"}.${entry.name}}}`;
}

export default function VariablesClient({
  variables,
  canWriteSettings,
  isAdmin,
  isSlave,
}: VariablesClientProps) {
  const router = useRouter();
  const [editor, setEditor] = useState<EditorState | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<ConfigVariableView | null>(null);
  const [copiedId, setCopiedId] = useState<number | null>(null);

  const [name, setName] = useState("");
  const [isSecret, setIsSecret] = useState(false);
  const [value, setValue] = useState("");
  const [description, setDescription] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);

  const canManage = canWriteSettings && !isSlave;
  const canEditEntry = (entry: ConfigVariableView) => canManage && (!entry.isSecret || isAdmin);

  const openCreate = () => {
    setName("");
    setIsSecret(false);
    setValue("");
    setDescription("");
    setFormError(null);
    setEditor({ mode: "create", existing: null });
  };

  const openEdit = (entry: ConfigVariableView) => {
    setName(entry.name);
    setIsSecret(entry.isSecret);
    setValue(entry.isSecret ? "" : (entry.value ?? ""));
    setDescription(entry.description ?? "");
    setFormError(null);
    setEditor({ mode: "edit", existing: entry });
  };

  const copyPlaceholder = async (entry: ConfigVariableView) => {
    const text = placeholderOf(entry);
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(entry.id);
      setTimeout(() => setCopiedId((prev) => (prev === entry.id ? null : prev)), 1500);
      toast.success(`Copied ${text}`);
    } catch {
      toast.error("Could not copy placeholder");
    }
  };

  const handleSave = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!editor) return;
    setFormError(null);
    setSaving(true);
    try {
      const isCreate = editor.mode === "create";
      const url = isCreate ? "/api/v1/variables" : `/api/v1/variables/${editor.existing!.id}`;
      const method = isCreate ? "POST" : "PUT";
      const payload: Record<string, unknown> = {
        name: name.trim(),
        description: description.trim() || null,
      };
      if (isCreate) {
        payload.isSecret = isSecret;
        payload.value = value;
      } else if (editor.existing!.isSecret) {
        if (value.length > 0) payload.value = value;
      } else {
        payload.value = value;
      }

      const response = await fetch(url, {
        method,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const body = await response.json().catch(() => ({}));
      if (!response.ok) {
        setFormError(typeof body?.error === "string" ? body.error : "Could not save entry");
        return;
      }
      setEditor(null);
      toast.success(isCreate ? `Created ${isSecret ? "secret" : "variable"} "${name.trim()}"` : `Updated "${name.trim()}"`);
      router.refresh();
    } catch {
      setFormError("Network error while saving");
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleteError(null);
    setDeleting(true);
    try {
      const response = await fetch(`/api/v1/variables/${deleteTarget.id}`, {
        method: "DELETE",
      });
      const body = await response.json().catch(() => ({}));
      if (!response.ok) {
        setDeleteError(typeof body?.error === "string" ? body.error : "Could not delete entry");
        return;
      }
      toast.success(`Deleted "${deleteTarget.name}"`);
      setDeleteTarget(null);
      router.refresh();
    } catch {
      setDeleteError("Network error while deleting");
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <PageHeader
        className="mb-0"
        breadcrumb={["Settings", "Variables and secrets"]}
        title="Variables and secrets"
        description="Reusable values referenced as {{var.NAME}} or {{secret.NAME}} in proxy host request headers and raw Caddy JSON. Secrets are encrypted at rest and never shown after saving."
        actions={
          canManage ? (
            <Button type="button" onClick={openCreate}>
              <Plus className="h-4 w-4" aria-hidden="true" />
              Add variable
            </Button>
          ) : undefined
        }
      />

      {isSlave && (
        <Banner tone="info" title="Read-only sync replica">
          Variables and secrets are managed on the master instance and synced here automatically.
        </Banner>
      )}

      {!isSlave && canWriteSettings && !isAdmin && (
        <Banner tone="info" title="Secrets are administrator-only">
          Your role can manage plain variables. Only administrators can create, rotate, delete, or reference secrets.
        </Banner>
      )}

      <SectionCard
        id="variables-list"
        title="Stored entries"
        headingLevel={2}
        divided={false}
      >
        {variables.length === 0 ? (
          <div className="px-5 py-10 text-center">
            <KeyRound className="mx-auto mb-2.5 h-8 w-8 text-soft" aria-hidden="true" />
            <p className="m-0 text-sm font-medium">No variables or secrets yet</p>
            <p className="m-0 mt-1 text-[13px] text-muted-foreground">
              Add a reusable value or API token to keep credentials out of raw Caddy JSON.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto border-t border-line">
            <table className="w-full min-w-[680px] border-collapse text-left text-[13px]">
              <thead>
                <tr className="border-b border-line bg-panel2 text-xs text-soft">
                  <th className="px-5 py-2.5 font-medium">Name</th>
                  <th className="px-3 py-2.5 font-medium">Type</th>
                  <th className="px-3 py-2.5 font-medium">Placeholder</th>
                  <th className="px-3 py-2.5 font-medium">Value</th>
                  <th className="px-3 py-2.5 font-medium">Usage</th>
                  <th className="px-5 py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody>
                {variables.map((entry) => {
                  const placeholder = placeholderOf(entry);
                  const editable = canEditEntry(entry);
                  return (
                    <tr key={entry.id} className="border-b border-line last:border-b-0">
                      <td className="px-5 py-3 align-top">
                        <div className="num font-medium">{entry.name}</div>
                        {entry.description && (
                          <div className="mt-0.5 text-xs text-soft">{entry.description}</div>
                        )}
                      </td>
                      <td className="px-3 py-3 align-top">
                        {entry.isSecret ? (
                          <span className="inline-flex items-center gap-1 rounded-md border border-warn/40 bg-warn-tint px-2 py-0.5 text-xs font-medium text-warn">
                            <Lock className="h-3 w-3" aria-hidden="true" />
                            Secret
                          </span>
                        ) : (
                          <span className="inline-flex items-center rounded-md border border-line bg-panel2 px-2 py-0.5 text-xs font-medium text-muted-foreground">
                            Variable
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-3 align-top">
                        <button
                          type="button"
                          onClick={() => copyPlaceholder(entry)}
                          className="num inline-flex items-center gap-1.5 rounded-md border border-line bg-panel2 px-2 py-0.5 text-xs transition-colors hover:bg-raise"
                          title={`Copy ${placeholder}`}
                        >
                          <span>{placeholder}</span>
                          {copiedId === entry.id ? (
                            <Check className="h-3 w-3 text-ok" aria-hidden="true" />
                          ) : (
                            <Copy className="h-3 w-3 text-soft" aria-hidden="true" />
                          )}
                        </button>
                      </td>
                      <td className="px-3 py-3 align-top">
                        {entry.isSecret ? (
                          <span className="num text-soft" aria-label="Secret value hidden">
                            ••••••••
                          </span>
                        ) : (
                          <span className="num block max-w-[260px] truncate" title={entry.value ?? ""}>
                            {entry.value || <span className="text-soft italic">(empty)</span>}
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-3 align-top text-muted-foreground">
                        {entry.usageCount === 0
                          ? "Unused"
                          : `Used by ${entry.usageCount} ${entry.usageCount === 1 ? "host" : "hosts"}`}
                      </td>
                      <td className="px-5 py-3 text-right align-top">
                        <div className="inline-flex items-center justify-end gap-1">
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            disabled={!editable}
                            aria-label={`Edit ${entry.name}`}
                            onClick={() => openEdit(entry)}
                          >
                            <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                            Edit
                          </Button>
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            disabled={!editable}
                            aria-label={`Delete ${entry.name}`}
                            className="text-bad hover:text-bad"
                            onClick={() => {
                              setDeleteError(null);
                              setDeleteTarget(entry);
                            }}
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                            Delete
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      <Dialog open={editor !== null} onOpenChange={(open) => !open && setEditor(null)}>
        <DialogContent className="sm:max-w-[480px]">
          <DialogHeader>
            <DialogTitle>
              {editor?.mode === "edit"
                ? `Edit ${editor.existing?.isSecret ? "secret" : "variable"}`
                : "Add variable or secret"}
            </DialogTitle>
            <DialogDescription>
              Use{" "}
              <span className="num">
                {`{{${(editor?.mode === "edit" ? editor.existing?.isSecret : isSecret) ? "secret" : "var"}.${name.trim() || "NAME"}}}`}
              </span>{" "}
              in request headers or raw Caddy JSON.
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleSave} className="flex flex-col gap-4">
            {formError && (
              <p role="alert" className="m-0 rounded-lg border border-bad/40 bg-bad/10 px-3 py-2 text-[13px] text-bad">
                {formError}
              </p>
            )}
            <div className="flex flex-col gap-1.5">
              <label htmlFor="var-name" className="text-[13px] font-medium">
                Name
              </label>
              <Input
                id="var-name"
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="UPSTREAM_API_KEY"
                className="num"
                required
                autoComplete="off"
                disabled={editor?.mode === "edit" && (editor.existing?.usageCount ?? 0) > 0}
              />
              <p className="m-0 text-xs text-soft">
                {editor?.mode === "edit" && (editor.existing?.usageCount ?? 0) > 0
                  ? "Cannot be renamed while referenced by proxy hosts."
                  : "Starts with a letter; letters, digits, _, ., and - (up to 64 chars)."}
              </p>
            </div>

            {editor?.mode === "create" && (
              <div className="flex items-center justify-between gap-3 rounded-lg border border-line bg-panel2 px-3.5 py-2.5">
                <div className="flex flex-col gap-0.5">
                  <label htmlFor="var-is-secret" className="text-[13px] font-medium">
                    Encrypt as secret
                  </label>
                  <span className="text-xs text-soft">
                    {isAdmin
                      ? "Encrypted at rest, hidden after save, and disallowed in response headers."
                      : "Only administrators can create secrets."}
                  </span>
                </div>
                <Switch
                  id="var-is-secret"
                  checked={isSecret}
                  disabled={!isAdmin}
                  onCheckedChange={setIsSecret}
                />
              </div>
            )}

            <div className="flex flex-col gap-1.5">
              <label htmlFor="var-value" className="text-[13px] font-medium">
                {editor?.mode === "edit" && editor.existing?.isSecret ? "New secret value" : "Value"}
              </label>
              {(editor?.mode === "edit" ? editor.existing?.isSecret : isSecret) ? (
                <Input
                  id="var-value"
                  type="password"
                  value={value}
                  onChange={(event) => setValue(event.target.value)}
                  placeholder={editor?.mode === "edit" ? "Leave blank to keep current secret" : "Enter secret value"}
                  className="num"
                  autoComplete="new-password"
                  required={editor?.mode === "create"}
                />
              ) : (
                <Textarea
                  id="var-value"
                  value={value}
                  onChange={(event) => setValue(event.target.value)}
                  placeholder="production"
                  rows={3}
                  className="num min-h-[72px]"
                  required={editor?.mode === "create"}
                />
              )}
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="var-description" className="text-[13px] font-medium">
                Description (optional)
              </label>
              <Input
                id="var-description"
                value={description}
                onChange={(event) => setDescription(event.target.value)}
                placeholder="Shared token for upstream API calls"
                maxLength={500}
              />
            </div>

            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setEditor(null)} disabled={saving}>
                Cancel
              </Button>
              <Button type="submit" disabled={saving}>
                {saving ? "Saving…" : editor?.mode === "edit" ? "Save changes" : "Create"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={deleteTarget !== null} onOpenChange={(open) => !open && setDeleteTarget(null)}>
        <DialogContent className="sm:max-w-[440px]">
          <DialogHeader>
            <DialogTitle>Delete {deleteTarget?.isSecret ? "secret" : "variable"}?</DialogTitle>
            <DialogDescription>
              This permanently removes <span className="num font-medium">{deleteTarget?.name}</span>. Entries still referenced by proxy hosts cannot be deleted.
            </DialogDescription>
          </DialogHeader>
          {deleteError && (
            <p role="alert" className="m-0 rounded-lg border border-bad/40 bg-bad/10 px-3 py-2 text-[13px] text-bad">
              {deleteError}
            </p>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setDeleteTarget(null)} disabled={deleting}>
              Cancel
            </Button>
            <Button type="button" variant="destructive" onClick={handleDelete} disabled={deleting}>
              {deleting ? "Deleting…" : "Delete"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
