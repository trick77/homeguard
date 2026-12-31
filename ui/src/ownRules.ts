import type { Policy, Rules } from "./api";

export type RuleAction = keyof Rules;

/** One of the owner's own domains; it covers all below the domain too. */
export interface OwnRule {
  action: RuleAction;
  domain: string;
  /** 0: for every profile. */
  policy: number;
}

/** The own domains of a profile, or with id 0 those of every profile. */
type RuleSet = Pick<Policy, "id" | "allow" | "block">;

const label = "[a-z0-9_-]{1,63}";
const valid = new RegExp(`^${label}(\\.${label})*$`);

/** Whether a rule can hold a name, as the server sees it (filter.ValidName). */
export function validName(name: string): boolean {
  const plain = name.toLowerCase().replace(/\.$/, "");
  return plain.length <= 253 && valid.test(plain);
}

/** Whether a rule for the domain counts for the name. */
export const covers = (domain: string, name: string) =>
  name === domain || name.endsWith(`.${domain}`);

/** The most specific of domains that covers name. */
function covering(name: string, domains: string[]): string | undefined {
  for (let at = name; ; at = at.slice(at.indexOf(".") + 1)) {
    if (domains.includes(at)) return at;
    if (!at.includes(".")) return undefined;
  }
}

function decides(name: string, set: RuleSet): OwnRule | undefined {
  for (const action of ["allow", "block"] as const) {
    const domain = covering(name, set[action]);
    if (domain !== undefined) return { action, domain, policy: set.id };
  }
}

/**
 * The own rule that decides for a name in a profile, in the order the filter
 * asks them (filter.Match): the profile's before those of every profile, in
 * each allow before block.
 */
export function ownRule(
  name: string,
  policy: RuleSet | undefined,
  global: Rules,
): OwnRule | undefined {
  return (
    (policy && decides(name, policy)) ?? decides(name, { ...global, id: 0 })
  );
}

const opposite = { allow: "block", block: "allow" } as const;

/** The set once the rule is stored: a domain is on one of its lists only. */
export function withRule<T extends Rules>(
  set: T,
  { action, domain }: Pick<OwnRule, "action" | "domain">,
): T {
  const other = opposite[action];
  return {
    ...set,
    // In the server's order.
    [action]: [
      ...set[action].filter((entry) => entry !== domain),
      domain,
    ].sort(),
    [other]: set[other].filter((entry) => entry !== domain),
  };
}

/** The set once the rule is removed; the domain's other action stays. */
export const withoutRule = <T extends Rules>(
  set: T,
  { action, domain }: Pick<OwnRule, "action" | "domain">,
): T => ({
  ...set,
  [action]: set[action].filter((entry) => entry !== domain),
});

/** What a new rule would do, going by the own rules alone. */
export interface Preview {
  /** Decides for the domain in the rule's target anyway: nothing changes. */
  pointless?: OwnRule;
  /** Of the same domain in the same target. */
  replaces?: OwnRule;
  /** Stays, and wins over the new rule for its domain or for the name. */
  wins?: OwnRule;
}

/** name is the one the rule is made for, at or below the rule's domain. */
export function previewRule(
  rule: OwnRule,
  name: string,
  policy: RuleSet,
  global: Rules,
): Preview {
  const target = rule.policy === 0 ? { ...global, id: 0 } : policy;
  const before = decides(rule.domain, target);
  if (before?.action === rule.action) return { pointless: before };
  const changed = withRule(target, rule);
  const after = decides(rule.domain, changed);
  if (after?.action !== rule.action) return { pointless: after };

  const other = opposite[rule.action];
  const wins = [rule.domain, name]
    .map((asked) =>
      rule.policy === 0
        ? ownRule(asked, policy, changed)
        : ownRule(asked, changed, global),
    )
    .find(
      (found) => found?.action !== rule.action || found.policy !== rule.policy,
    );
  return {
    replaces: target[other].includes(rule.domain)
      ? { ...rule, action: other }
      : undefined,
    wins,
  };
}
