"use client";

import { Input } from "@/components/ui/input";
import { AddButton, ChipInput, FieldError, RemoveButton, useFieldProps } from "./fields";
import { rowKey, type HeaderPairRow, type HeadersForm } from "./model";

function HeaderPairRows({
  idPrefix,
  direction,
  rows,
  onChange,
  namePlaceholder,
  valuePlaceholder,
  addLabel,
}: {
  idPrefix: string;
  direction: "req" | "res";
  rows: HeaderPairRow[];
  onChange: (rows: HeaderPairRow[]) => void;
  namePlaceholder: string;
  valuePlaceholder: string;
  addLabel: string;
}) {
  return (
    <div className="flex flex-col gap-2">
      {rows.map((row, index) => (
        <PairRow
          key={row.key}
          id={`${idPrefix}-${direction}-set-${index}`}
          row={row}
          labelPrefix={direction === "req" ? "Request" : "Response"}
          index={index}
          namePlaceholder={namePlaceholder}
          valuePlaceholder={valuePlaceholder}
          onChange={(next) =>
            onChange(rows.map((current) => (current.key === row.key ? next : current)))
          }
          onRemove={() => onChange(rows.filter((current) => current.key !== row.key))}
        />
      ))}
      <div>
        <AddButton
          onClick={() =>
            onChange([...rows, { key: rowKey("hdr"), name: "", value: "" }])
          }
        >
          {addLabel}
        </AddButton>
      </div>
    </div>
  );
}

function PairRow({
  id,
  row,
  labelPrefix,
  index,
  namePlaceholder,
  valuePlaceholder,
  onChange,
  onRemove,
}: {
  id: string;
  row: HeaderPairRow;
  labelPrefix: string;
  index: number;
  namePlaceholder: string;
  valuePlaceholder: string;
  onChange: (row: HeaderPairRow) => void;
  onRemove: () => void;
}) {
  const nameProps = useFieldProps(`${id}-name`);
  const valueProps = useFieldProps(`${id}-val`);
  return (
    <div className="flex flex-col gap-1">
      <div className="grid grid-cols-[minmax(0,220px)_minmax(0,1fr)_32px] items-center gap-2">
        <Input
          {...nameProps}
          aria-label={`${labelPrefix} header ${index + 1} name`}
          value={row.name}
          placeholder={namePlaceholder}
          className="num"
          autoComplete="off"
          onChange={(event) => onChange({ ...row, name: event.target.value })}
        />
        <Input
          {...valueProps}
          aria-label={`${labelPrefix} header ${index + 1} value`}
          value={row.value}
          placeholder={valuePlaceholder}
          className="num"
          autoComplete="off"
          onChange={(event) => onChange({ ...row, value: event.target.value })}
        />
        <RemoveButton
          label={`Remove ${labelPrefix.toLowerCase()} header ${row.name.trim() || index + 1}`}
          onClick={onRemove}
        />
      </div>
      <FieldError id={`${id}-name`} />
      <FieldError id={`${id}-val`} />
    </div>
  );
}

export function HeadersEditor({
  idPrefix,
  headers,
  onChange,
  isAdmin,
}: {
  idPrefix: string;
  headers: HeadersForm;
  onChange: (headers: HeadersForm) => void;
  isAdmin: boolean;
}) {
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-col gap-3">
        <div className="flex flex-col gap-0.5">
          <span className="text-[13px] font-medium">Request headers</span>
          <span className="text-xs text-soft">
            Sent to the upstream. Values may use <span className="num">{`{{var.NAME}}`}</span>
            {isAdmin ? (
              <>
                {" "}
                or <span className="num">{`{{secret.NAME}}`}</span>
              </>
            ) : null}
            .
          </span>
        </div>
        <div className="flex flex-col gap-1.5">
          <span className="text-xs font-medium text-muted-foreground">Set</span>
          <HeaderPairRows
            idPrefix={idPrefix}
            direction="req"
            rows={headers.requestSet}
            onChange={(requestSet) => onChange({ ...headers, requestSet })}
            namePlaceholder="X-Upstream-Token"
            valuePlaceholder={isAdmin ? "{{secret.API_TOKEN}}" : "{{var.APP_ENV}}"}
            addLabel="Add request header"
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <span className="text-xs font-medium text-muted-foreground">Remove</span>
          <ChipInput
            id={`${idPrefix}-req-rm`}
            label="Remove request headers"
            listLabel="Removed request headers"
            values={headers.requestRemove}
            onChange={(requestRemove) => onChange({ ...headers, requestRemove })}
            placeholder="Header name, e.g. X-Debug"
            addLabel="Add"
            normalize={(value) => value.trim()}
          />
          <FieldError id={`${idPrefix}-req-rm`} />
        </div>
      </div>

      <div className="flex flex-col gap-3 border-t border-line pt-4">
        <div className="flex flex-col gap-0.5">
          <span className="text-[13px] font-medium">Response headers</span>
          <span className="text-xs text-soft">
            Returned to the client. May use <span className="num">{`{{var.NAME}}`}</span> only (no secrets or request cookies).
          </span>
        </div>
        <div className="flex flex-col gap-1.5">
          <span className="text-xs font-medium text-muted-foreground">Set</span>
          <HeaderPairRows
            idPrefix={idPrefix}
            direction="res"
            rows={headers.responseSet}
            onChange={(responseSet) => onChange({ ...headers, responseSet })}
            namePlaceholder="Cache-Control"
            valuePlaceholder="no-store"
            addLabel="Add response header"
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <span className="text-xs font-medium text-muted-foreground">Remove</span>
          <ChipInput
            id={`${idPrefix}-res-rm`}
            label="Remove response headers"
            listLabel="Removed response headers"
            values={headers.responseRemove}
            onChange={(responseRemove) => onChange({ ...headers, responseRemove })}
            placeholder="Header name, e.g. X-Powered-By"
            addLabel="Add"
            normalize={(value) => value.trim()}
          />
          <FieldError id={`${idPrefix}-res-rm`} />
        </div>
      </div>
    </div>
  );
}
