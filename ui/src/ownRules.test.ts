import {
  type OwnRule,
  ownRule,
  previewRule,
  validName,
  withoutRule,
  withRule,
} from "./ownRules";

const set = (allow: string[], block: string[] = []) => ({ allow, block });
const kids = (allow: string[], block: string[] = []) => ({
  id: 2,
  allow,
  block,
});
const none = set([]);

const allows = (domain: string, policy = 2): OwnRule => ({
  action: "allow",
  domain,
  policy,
});
const blocks = (domain: string, policy = 2): OwnRule => ({
  action: "block",
  domain,
  policy,
});

const name = "a.shop.example";

test.each([
  ["no rule", kids([]), none, undefined],
  [
    "the profile's allow before its block",
    kids(["shop.example"], [name]),
    set([], [name]),
    allows("shop.example"),
  ],
  [
    "the profile's block before the allow of every profile",
    kids([], ["shop.example"]),
    set([name]),
    blocks("shop.example"),
  ],
  [
    "the profile's allow before the block of every profile",
    kids(["shop.example"]),
    set([], [name]),
    allows("shop.example"),
  ],
  [
    "of those of every profile the allow before the block",
    kids([]),
    set(["shop.example"], [name]),
    allows("shop.example", 0),
  ],
  [
    "the block of every profile last",
    kids(["other.example"], ["b.shop.example"]),
    set(["other.example"], ["shop.example"]),
    blocks("shop.example", 0),
  ],
  [
    "a profile that is not known has none",
    undefined,
    set([], [name]),
    blocks(name, 0),
  ],
])("%s decides", (_, policy, global, expected) => {
  expect(ownRule(name, policy, global)).toEqual(expected);
});

const long = "a".repeat(63);
/** Of 253 characters. */
const longest = `${long}.${long}.${long}.${"a".repeat(61)}`;

test.each([
  ["shop.example", true],
  ["Shop.Example.", true],
  ["_dns._udp.a-b.example", true],
  ["1.2.3.4", true],
  ["localhost", true],
  [`${long}.example`, true],
  [`a${long}.example`, false],
  [longest, true],
  [`${longest}.`, true],
  [`${longest}a`, false],
  ["", false],
  [".", false],
  ["shop.example..", false],
  [".shop.example", false],
  ["a..example", false],
  ["two words.example", false],
  ["*.example", false],
  ["a\\.b.example", false],
  ["bücher.example", false],
  ["fe80::1", false],
  ["shop.example\n", false],
])("a rule can hold %j: %s", (asked, expected) => {
  expect(validName(asked)).toBe(expected);
});

test("a stored rule takes its place, a removed one leaves the other action", () => {
  const rules = set(["b.example"], [name]);
  expect(withRule(rules, allows(name))).toEqual(set([name, "b.example"]));
  expect(withoutRule(rules, blocks(name))).toEqual(set(["b.example"]));
  expect(withoutRule(rules, allows(name))).toEqual(rules);
});

test("a rule covers its domain and what is below, label by label", () => {
  const rules = kids([], ["b.example"]);
  expect(ownRule("b.example", rules, none)).toEqual(blocks("b.example"));
  expect(ownRule("x.a.b.example", rules, none)).toEqual(blocks("b.example"));
  expect(ownRule("xb.example", rules, none)).toBeUndefined();
  expect(ownRule("example", rules, none)).toBeUndefined();
});

test("of several that cover a name the most specific is named", () => {
  const rules = kids([], ["example", name, "shop.example"]);
  expect(ownRule(name, rules, none)).toEqual(blocks(name));
  expect(ownRule(`x.${name}`, rules, none)).toEqual(blocks(name));
  expect(ownRule("b.shop.example", rules, none)).toEqual(
    blocks("shop.example"),
  );
});

test.each([
  ["nothing in the way", blocks(name), kids([]), none, {}],
  [
    "one of the same effect in the target covers it",
    blocks(name),
    kids([], ["shop.example"]),
    none,
    { pointless: blocks("shop.example") },
  ],
  [
    "one of the same effect elsewhere does not count",
    blocks(name),
    kids([]),
    set([], [name]),
    {},
  ],
  [
    "the same domain with the other action is replaced",
    blocks(name),
    kids([name]),
    none,
    { replaces: allows(name) },
  ],
  [
    "it is replaced below one of the same effect too",
    blocks(name),
    kids([name], ["shop.example"]),
    none,
    { replaces: allows(name) },
  ],
  [
    "another one of the profile goes on winning",
    blocks(name),
    kids(["shop.example"]),
    none,
    { pointless: allows("shop.example") },
  ],
  [
    "it does so even when the same domain is replaced",
    blocks(name),
    kids([name, "shop.example"]),
    none,
    { pointless: allows("shop.example") },
  ],
  [
    "an allow wins over a block that covers the name",
    allows(name),
    kids([], ["shop.example"]),
    none,
    {},
  ],
  [
    "another one of every profile goes on winning",
    blocks(name, 0),
    kids([]),
    set(["shop.example"]),
    { pointless: allows("shop.example", 0) },
  ],
  [
    "the profile keeps its own",
    blocks(name, 0),
    kids(["shop.example"]),
    none,
    { wins: allows("shop.example") },
  ],
  [
    "the profile keeps its own beside one that is replaced",
    allows(name, 0),
    kids([], [name]),
    set([], [name]),
    { replaces: blocks(name, 0), wins: blocks(name) },
  ],
  [
    "the name keeps its own below a wider rule",
    blocks("shop.example"),
    kids([name]),
    none,
    { wins: allows(name) },
  ],
  [
    "the profile keeps its own for the name below a wider rule",
    blocks("shop.example", 0),
    kids([name]),
    none,
    { wins: allows(name) },
  ],
])("preview: %s", (_, rule, policy, global, expected) => {
  expect(previewRule(rule, name, policy, global)).toEqual(expected);
});
