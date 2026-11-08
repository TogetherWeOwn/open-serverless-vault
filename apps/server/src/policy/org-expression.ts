// SPDX-License-Identifier: AGPL-3.0-or-later
/** Internal predicate representation shared by offline point checks and SQL guards. */
export type Scalar = string | number | null;
export type Row = Readonly<Record<string, Scalar>>;
export const ORG_FACT_TABLES = [
  "memberships",
  "groups",
  "group_members",
  "collection_users",
  "collection_groups",
  "collections",
  "ciphers",
  "cipher_collections",
] as const;
export type FactTable = (typeof ORG_FACT_TABLES)[number];
export type Facts = { readonly [K in FactTable]: readonly Row[] };
type Operand = { value: Scalar } | { column: string };
export type Expression =
  | { op: "eq"; left: Operand; right: Operand }
  | { op: "and" | "or"; terms: readonly Expression[] }
  | { op: "not"; term: Expression }
  | { op: "exists"; table: FactTable; alias: string; term: Expression };

function identifier(value: string): string {
  if (!/^[a-z_][a-z0-9_]*$/i.test(value)) throw new Error("Invalid policy identifier");
  return `"${value}"`;
}
export const column = (name: string): Operand => {
  const parts = name.split(".");
  if (parts.length !== 2) throw new Error("Policy columns require an alias");
  for (const part of parts) identifier(part);
  return { column: name };
};
export const value = (literal: Scalar): Operand => ({ value: literal });
export const eq = (left: Operand, right: Operand): Expression => ({ op: "eq", left, right });
export const all = (...terms: Expression[]): Expression => ({ op: "and", terms });
export const any = (...terms: Expression[]): Expression => ({ op: "or", terms });
export const not = (term: Expression): Expression => ({ op: "not", term });
export const exists = (table: FactTable, alias: string, term: Expression): Expression => ({
  op: "exists",
  table,
  alias,
  term,
});

export function evaluate(expression: Expression, facts: Facts): boolean {
  function visit(node: Expression, rows: Readonly<Record<string, Row>>): boolean {
    function operand(item: Operand): Scalar {
      if ("value" in item) return item.value;
      const [alias, name] = item.column.split(".") as [string, string];
      const result = rows[alias]?.[name];
      if (result === undefined) throw new Error("Missing policy fact column");
      return result;
    }
    switch (node.op) {
      case "eq":
        return operand(node.left) === operand(node.right);
      case "and":
        return node.terms.every((term) => visit(term, rows));
      case "or":
        return node.terms.some((term) => visit(term, rows));
      case "not":
        return !visit(node.term, rows);
      case "exists":
        return facts[node.table].some((row) => visit(node.term, { ...rows, [node.alias]: row }));
    }
  }
  return visit(expression, {});
}

/** No caller-controlled SQL text; parameters remain composable with batch stamp binds. */
export function compile(expression: Expression, firstSlot = 1): { sql: string; params: Scalar[] } {
  if (!Number.isSafeInteger(firstSlot) || firstSlot < 1)
    throw new Error("Invalid policy bind slot");
  const params: Scalar[] = [];
  function operand(item: Operand): string {
    if ("column" in item) return item.column.split(".").map(identifier).join(".");
    let index = params.indexOf(item.value);
    if (index < 0) {
      index = params.length;
      params.push(item.value);
    }
    return `?${firstSlot + index}`;
  }
  function visit(node: Expression): string {
    switch (node.op) {
      case "eq":
        return `(${operand(node.left)} IS ${operand(node.right)})`;
      case "and":
        return node.terms.length ? `(${node.terms.map(visit).join(" AND ")})` : "1";
      case "or":
        return node.terms.length ? `(${node.terms.map(visit).join(" OR ")})` : "0";
      case "not":
        return `(NOT ${visit(node.term)})`;
      case "exists":
        return `EXISTS (SELECT 1 FROM ${identifier(`offline_${node.table}`)} AS ${identifier(node.alias)} WHERE ${visit(node.term)})`;
    }
  }
  return { sql: visit(expression), params };
}
