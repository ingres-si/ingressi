// SPDX-License-Identifier: Elastic-2.0
"use client";

import { useMemo, useState } from "react";
import { toast } from "sonner";
import { BellOff, Plus, Trash2 } from "lucide-react";
import { AppDialog } from "@/components/ui/AppDialog";
import { Banner } from "@/components/ui/Banner";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { EmptyState } from "@/components/ui/EmptyState";
import { Pagination } from "@/components/ui/Pagination";
import { SearchField } from "@/components/ui/SearchField";
import { SectionCard } from "@/components/ui/SectionCard";
import { SegmentedControl } from "@/components/ui/SegmentedControl";
import { StatusDot } from "@/components/ui/StatusDot";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useFormat } from "@/components/preferences/PreferencesProvider";
import { cn } from "@/lib/utils";
import { paginate } from "@/src/lib/pagination";
import { CHANNEL_TYPE_LABELS, type AlertChannelView, type AlertRuleView } from "@/ee/alerting/types";
import type { BulkAlertRuleOperation } from "@/ee/alerting/rules";
import { bulkAlertRulesAction, deleteAlertRuleAction, setAlertRuleEnabledAction } from "./actions";
import { conditionLine, RULE_SEVERITY } from "./format";
import { Chip, SeverityPill } from "./parts";
import { useEndSilence, useSilenceHeadline } from "./silence";

type Props = {
  rules: AlertRuleView[];
  channels: AlertChannelView[];
  canWrite: boolean;
  onCreate: () => void;
  onEdit: (rule: AlertRuleView) => void;
  /** Opens the mute dialog. */
  onMute?: (rule: AlertRuleView) => void;
  /** When the page was rendered (ms), for "Muted until 18:00". */
  now?: number;
};

function earliest(values: (string | null)[]): string | null {
  const present = values.filter((value): value is string => Boolean(value)).sort();
  return present[0] ?? null;
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

export default function RulesTab({ rules, channels, canWrite, onCreate, onEdit, onMute, now = Date.now() }: Props) {
  const format = useFormat();
  const [busy, setBusy] = useState(false);
  const unmute = useEndSilence();
  const headline = useSilenceHeadline(now);
  const [confirmDelete, setConfirmDelete] = useState<AlertRuleView | null>(null);
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<ReadonlySet<number>>(() => new Set());
  const [bulkChannelsOpen, setBulkChannelsOpen] = useState(false);
  const [bulkChannelMode, setBulkChannelMode] = useState<"default" | "custom">("default");
  const [bulkChannelIds, setBulkChannelIds] = useState<number[]>([]);
  const [bulkError, setBulkError] = useState<string | null>(null);

  const channelById = useMemo(() => new Map(channels.map((channel) => [channel.id, channel])), [channels]);
  const defaultChannels = useMemo(() => channels.filter((channel) => channel.isDefault), [channels]);
  const needle = search.trim().toLowerCase();
  // Built-in rules first, then yours (each by name, as listed).
  const ordered = [...rules].sort((a, b) => Number(b.builtIn !== null) - Number(a.builtIn !== null));
  // Name, condition, scope and channel names (including default channels).
  const matching = needle
    ? ordered.filter((rule) => {
        const effectiveNames = rule.useDefaultChannels
          ? ["default", ...defaultChannels.map((channel) => channel.name)]
          : rule.channelIds.map((id) => channelById.get(id)?.name ?? "");
        return [rule.name, conditionLine(rule), rule.scopeLabel, ...effectiveNames].some((text) =>
          text.toLowerCase().includes(needle)
        );
      })
    : ordered;
  const shown = paginate(matching, page);
  const enabledCount = rules.filter((rule) => rule.enabled).length;

  const selectedRules = shown.items.filter((rule) => selected.has(rule.id));
  const allSelected = shown.items.length > 0 && selectedRules.length === shown.items.length;
  const someSelected = selectedRules.length > 0 && !allSelected;
  const anyEnabled = selectedRules.some((rule) => rule.enabled);
  const anyDisabled = selectedRules.some((rule) => !rule.enabled);

  function toggleOne(id: number, checked: boolean) {
    setSelected((previous) => {
      const next = new Set(previous);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  function toggleAll(checked: boolean) {
    setSelected((previous) => {
      const next = new Set(previous);
      for (const rule of shown.items) {
        if (checked) next.add(rule.id);
        else next.delete(rule.id);
      }
      return next;
    });
  }

  function openBulkChannels() {
    setBulkError(null);
    const allDefault = selectedRules.every((rule) => rule.useDefaultChannels);
    setBulkChannelMode(allDefault ? "default" : defaultChannels.length > 0 ? "default" : "custom");
    setBulkChannelIds([]);
    setBulkChannelsOpen(true);
  }

  function toggleBulkChannel(id: number, checked: boolean) {
    setBulkChannelIds((previous) =>
      checked ? [...new Set([...previous, id])] : previous.filter((existing) => existing !== id)
    );
  }

  async function setEnabled(rule: AlertRuleView, enabled: boolean) {
    if (busy) return;
    setBusy(true);
    try {
      const result = await setAlertRuleEnabledAction(rule.id, enabled);
      if (!result.ok) toast.error(result.error);
    } catch {
      toast.error("Could not update the rule. Check the server connection and try again.");
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (!confirmDelete || busy) return;
    const rule = confirmDelete;
    setBusy(true);
    try {
      const result = await deleteAlertRuleAction(rule.id);
      if (result.ok) {
        toast.success("Rule deleted");
        setSelected((previous) => {
          const next = new Set(previous);
          next.delete(rule.id);
          return next;
        });
      } else {
        toast.error(result.error);
      }
      setConfirmDelete(null);
    } catch {
      toast.error("Could not delete the rule. Check the server connection and try again.");
    } finally {
      setBusy(false);
    }
  }

  async function runBulk(operation: BulkAlertRuleOperation) {
    const ids = selectedRules.map((rule) => rule.id);
    if (ids.length === 0 || busy) return;
    setBusy(true);
    setBulkError(null);
    try {
      const result = await bulkAlertRulesAction(ids, operation);
      if (!result.ok) {
        if (operation.type === "set_channels") setBulkError(result.error);
        else toast.error(result.error);
        return;
      }
      toast.success(result.message ?? `Updated ${plural(ids.length, "rule")}`);
      setBulkChannelsOpen(false);
      setSelected(new Set());
    } catch {
      const message = "Could not update the selected rules. Check the server connection and try again.";
      if (operation.type === "set_channels") setBulkError(message);
      else toast.error(message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <SectionCard
        title="Rules"
        actions={
          rules.length > 0 && (
            <>
              <span className="text-[13px] text-muted-foreground">
                <span className="num">{enabledCount}</span> of <span className="num">{rules.length}</span> enabled
              </span>
              <SearchField
                type="search"
                aria-label="Search rules"
                placeholder="Search rules"
                value={search}
                onChange={(event) => {
                  setSearch(event.target.value);
                  setPage(1);
                }}
                className="w-full sm:w-56"
              />
            </>
          )
        }
        footer={
          shown.pageCount > 1 ? (
            <Pagination page={shown.page} perPage={shown.perPage} total={shown.total} noun="rules" label="Pages of rules" onPageChange={setPage} />
          ) : undefined
        }
      >
        {rules.length === 0 ? (
          <EmptyState
            compact
            title="No rules yet"
            action={
              canWrite ? (
                <Button size="sm" onClick={onCreate}>
                  <Plus /> New rule
                </Button>
              ) : undefined
            }
          />
        ) : shown.items.length === 0 ? (
          <EmptyState compact icon={null} title="No rule matches" />
        ) : (
          <>
            {canWrite && selectedRules.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 border-b border-line bg-brand-tint px-[18px] py-2.5 text-[13px]">
                <span className="mr-2 font-semibold" aria-live="polite">
                  {plural(selectedRules.length, "rule")} selected
                </span>
                <Button variant="outline" size="sm" disabled={busy} onClick={openBulkChannels}>
                  Set channels…
                </Button>
                {anyDisabled && (
                  <Button variant="outline" size="sm" disabled={busy} onClick={() => runBulk({ type: "enable" })}>
                    Enable
                  </Button>
                )}
                {anyEnabled && (
                  <Button variant="outline" size="sm" disabled={busy} onClick={() => runBulk({ type: "disable" })}>
                    Disable
                  </Button>
                )}
                <Button variant="ghost" size="sm" className="ml-auto" onClick={() => setSelected(new Set())}>
                  Clear selection
                </Button>
              </div>
            )}
            <Table className="min-w-[1080px]">
            <TableHeader>
              <TableRow>
                {canWrite && (
                  <TableHead scope="col" className="w-[44px] pr-0">
                    <Checkbox
                      checked={allSelected ? true : someSelected ? "indeterminate" : false}
                      onCheckedChange={(checked) => toggleAll(checked === true)}
                      aria-label="Select all rules on this page"
                    />
                  </TableHead>
                )}
                <TableHead scope="col">Condition</TableHead>
                <TableHead scope="col">Scope</TableHead>
                <TableHead scope="col">For</TableHead>
                <TableHead scope="col">Severity</TableHead>
                <TableHead scope="col">Channels</TableHead>
                <TableHead scope="col">Last fired</TableHead>
                <TableHead scope="col" className="text-right">Enabled</TableHead>
                {canWrite && (
                  <TableHead scope="col" className="w-[170px]">
                    <span className="sr-only">Actions</span>
                  </TableHead>
                )}
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.items.map((rule) => {
                const severity = RULE_SEVERITY[rule.type];
                const firingSince = rule.enabled ? earliest(rule.firing.map((item) => item.firedAt)) : null;
                const isSelected = selected.has(rule.id);
                return (
                  <TableRow key={rule.id} className={cn("align-top", !rule.enabled && "opacity-60", isSelected && "bg-brand-tint")}>
                    {canWrite && (
                      <TableCell className="py-3 pr-0">
                        <Checkbox
                          checked={isSelected}
                          onCheckedChange={(checked) => toggleOne(rule.id, checked === true)}
                          aria-label={`Select rule ${rule.name}`}
                        />
                      </TableCell>
                    )}
                    <TableCell className="py-3">
                      <div className="flex flex-col gap-0.5">
                        <span className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold">{rule.name}</span>
                          {rule.builtIn && (
                            <span
                              className="rounded-full border border-line2 px-1.5 text-[11px] leading-4 text-muted-foreground"
                              title="Comes with Ingressi. Change or disable it; it cannot be deleted."
                            >
                              Built-in
                            </span>
                          )}
                        </span>
                        <span className="flex flex-wrap items-center gap-1.5 text-xs text-soft">
                          {conditionLine(rule)}
                          {rule.explain && (
                            <span className="rounded-full border border-line2 px-1.5 text-[11px] leading-4 text-muted-foreground">AI explanation</span>
                          )}
                        </span>
                        {rule.enabled && rule.pending.length > 0 && (
                          <span className="text-xs text-warn">
                            <span className="num">{rule.pending.length}</span> waiting out the <span className="num">{rule.forMinutes}</span> min duration
                          </span>
                        )}
                        {rule.mute && (
                          <span
                            className="flex items-center gap-1 text-xs font-semibold text-muted-foreground"
                            title={[rule.mute.createdByName, rule.mute.note].filter(Boolean).join(": ") || undefined}
                          >
                            <BellOff aria-hidden="true" className="h-3 w-3" />
                            {headline(rule.mute)}
                          </span>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="py-3">{rule.scopeLabel}</TableCell>
                    <TableCell className="py-3 whitespace-nowrap">
                      {rule.forMinutes > 0 ? <span className="num">{rule.forMinutes} min</span> : <span className="text-muted-foreground">At once</span>}
                    </TableCell>
                    <TableCell className="py-3">
                      <div className="flex flex-col items-start gap-0.5">
                        <SeverityPill severity={severity.severity} />
                        {severity.note && <span className="text-xs text-soft">{severity.note}</span>}
                      </div>
                    </TableCell>
                    <TableCell className="py-3">
                      {rule.useDefaultChannels ? (
                        defaultChannels.length === 0 ? (
                          <span
                            className="text-muted-foreground"
                            title="Uses default channels once a channel is marked as default on the Channels tab"
                          >
                            Default (none set)
                          </span>
                        ) : (
                          <span className="flex flex-wrap items-center gap-1">
                            <span
                              className="rounded-full border border-line2 px-1.5 text-[11px] leading-4 text-muted-foreground"
                              title="Follows channels marked as default"
                            >
                              Default
                            </span>
                            {defaultChannels.map((channel) => {
                              const failing = Boolean(channel.enabled && channel.lastDeliveryError);
                              return (
                                <Chip
                                  key={channel.id}
                                  tone={failing ? "bad" : undefined}
                                  title={
                                    !channel.enabled
                                      ? "Default channel is disabled"
                                      : failing
                                        ? `Last delivery failed: ${channel.lastDeliveryError}`
                                        : undefined
                                  }
                                >
                                  {channel.name}
                                  {!channel.enabled && " (off)"}
                                </Chip>
                              );
                            })}
                          </span>
                        )
                      ) : rule.channelIds.length === 0 ? (
                        <span className="text-muted-foreground" title="Its alerts are listed in Ingressi only">
                          Not sent
                        </span>
                      ) : (
                        <span className="flex flex-wrap gap-1">
                          {rule.channelIds.map((id) => {
                            const channel = channelById.get(id);
                            const failing = Boolean(channel?.enabled && channel.lastDeliveryError);
                            return (
                              <Chip key={id} tone={failing ? "bad" : undefined} title={failing ? `Last delivery failed: ${channel!.lastDeliveryError}` : undefined}>
                                {channel?.name ?? `#${id}`}
                              </Chip>
                            );
                          })}
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="py-3 whitespace-nowrap">
                      {rule.enabled && rule.firing.length > 0 ? (
                        <StatusDot
                          tone="warn"
                          label={
                            <span className="font-semibold">
                              {`Open (${rule.firing.length})${firingSince ? ` since ${format.date(firingSince)}` : ""}`}
                            </span>
                          }
                        />
                      ) : rule.lastFiredAt ? (
                        <span className="num">{format.dateTime(rule.lastFiredAt)}</span>
                      ) : (
                        <span className="text-soft">Never</span>
                      )}
                    </TableCell>
                    <TableCell className="py-3 text-right">
                      {canWrite ? (
                        <Switch
                          checked={rule.enabled}
                          disabled={busy}
                          onCheckedChange={(checked) => setEnabled(rule, checked)}
                          aria-label={`Enabled: ${rule.name}`}
                        />
                      ) : (
                        <span className="text-muted-foreground">{rule.enabled ? "On" : "Off"}</span>
                      )}
                    </TableCell>
                    {canWrite && (
                      <TableCell className="py-2.5 text-right whitespace-nowrap">
                        {rule.mute ? (
                          <Button
                            variant="link"
                            size="sm"
                            className="px-2"
                            disabled={unmute.pending}
                            onClick={() => unmute.end(rule.mute!)}
                            aria-label={`Unmute rule ${rule.name}`}
                          >
                            Unmute
                          </Button>
                        ) : (
                          rule.enabled &&
                          onMute && (
                            <Button
                              variant="link"
                              size="sm"
                              className="px-2"
                              onClick={() => onMute(rule)}
                              aria-label={`Mute rule ${rule.name}`}
                            >
                              Mute…
                            </Button>
                          )
                        )}
                        <Button
                          variant="link"
                          size="sm"
                          className="px-2"
                          onClick={() => onEdit(rule)}
                          aria-label={`Edit rule ${rule.name}`}
                        >
                          Edit
                        </Button>
                        {rule.builtIn ? (
                          // Keeps the column aligned; built-in rules are disabled, not deleted.
                          <span aria-hidden="true" className="inline-block size-8 align-middle" />
                        ) : (
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            title="Delete"
                            aria-label={`Delete rule ${rule.name}`}
                            disabled={busy}
                            onClick={() => setConfirmDelete(rule)}
                          >
                            <Trash2 />
                          </Button>
                        )}
                      </TableCell>
                    )}
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
          </>
        )}
      </SectionCard>

      <AppDialog
        open={bulkChannelsOpen}
        onClose={() => setBulkChannelsOpen(false)}
        title={`Set channels for ${plural(selectedRules.length, "rule")}`}
        submitLabel="Apply"
        onSubmit={() =>
          runBulk({
            type: "set_channels",
            useDefaultChannels: bulkChannelMode === "default",
            channelIds: bulkChannelMode === "default" ? [] : bulkChannelIds,
          })
        }
        isSubmitting={busy}
        maxWidth="md"
      >
        <div className="flex flex-col gap-4">
          <SegmentedControl
            size="sm"
            label="Notification channels for selected rules"
            value={bulkChannelMode}
            onChange={setBulkChannelMode}
            options={[
              { value: "default", label: "Default channels" },
              { value: "custom", label: "Chosen channels" },
            ]}
          />
          {bulkChannelMode === "default" ? (
            defaultChannels.length === 0 ? (
              <p className="text-[13px] text-muted-foreground">
                No default channel is set yet. Mark a channel as default on the Channels tab and these rules will notify it automatically.
              </p>
            ) : (
              <div className="flex flex-col gap-1.5">
                <div className="flex flex-wrap gap-1.5">
                  {defaultChannels.map((channel) => (
                    <Chip key={channel.id} tone={channel.enabled && channel.lastDeliveryError ? "bad" : undefined}>
                      {channel.name}
                      {!channel.enabled && " (disabled)"}
                    </Chip>
                  ))}
                </div>
                <p className="text-xs text-muted-foreground">Selected rules will follow default channels automatically.</p>
              </div>
            )
          ) : channels.length === 0 ? (
            <p className="text-[13px] text-muted-foreground">
              No channels yet. Add a channel on the Channels tab first, or apply now to keep these rules in Ingressi only.
            </p>
          ) : (
            <div className="flex flex-col gap-1.5">
              {channels.map((channel) => (
                <label key={channel.id} className="flex items-center gap-2 text-sm">
                  <Checkbox
                    checked={bulkChannelIds.includes(channel.id)}
                    onCheckedChange={(checked) => toggleBulkChannel(channel.id, checked === true)}
                  />
                  {channel.name} <span className="text-xs text-muted-foreground">{CHANNEL_TYPE_LABELS[channel.type]}</span>
                </label>
              ))}
              {bulkChannelIds.length === 0 && (
                <p className="text-xs text-muted-foreground">None chosen: alerts will be listed in Ingressi only.</p>
              )}
            </div>
          )}
          {bulkError && (
            <Banner tone="bad" live>
              {bulkError}
            </Banner>
          )}
        </div>
      </AppDialog>

      <AppDialog
        open={confirmDelete !== null}
        onClose={() => setConfirmDelete(null)}
        title={`Delete rule "${confirmDelete?.name ?? ""}"?`}
        submitLabel="Delete"
        onSubmit={remove}
        isSubmitting={busy}
      >
        <p className="text-sm text-muted-foreground">
          What it was firing is forgotten without resolve notices, so a PagerDuty incident it opened stays open. Its history is kept.
        </p>
      </AppDialog>
    </>
  );
}
