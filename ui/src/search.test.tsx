import { matcher } from "./search";

const fields = [
  { text: "Küche TV" },
  { text: "192.168.1.52", unseen: "192.168.1.52" },
  { text: "fd00:12ab::7", unseen: "fd00:12ab::7" },
  { text: "a4:83:e7:0b:fd:00", mac: true, unseen: "a4:83:e7:0b:fd:00" },
];
const find = (text: string) => matcher(text)(fields)?.unseen;

test.each(["", "  ", "küc", "KUCHE", "tv küche"])(
  "%j is found in what shows",
  (text) => expect(find(text)).toEqual([]),
);

test.each([
  ["1.52", "192.168.1.52"],
  ["12AB", "fd00:12ab::7"],
  ["83:e7", "a4:83:e7:0b:fd:00"],
  ["83-E7", "a4:83:e7:0b:fd:00"],
  ["3e70b", "a4:83:e7:0b:fd:00"],
  ["tv a483e7", "a4:83:e7:0b:fd:00"],
])("%j is found in what does not show, and says where", (text, unseen) =>
  expect(find(text)).toEqual([unseen]),
);

test("each of several words says where it is, once", () => {
  expect(find("83:e7 1.52 168 a483")).toEqual([
    "a4:83:e7:0b:fd:00",
    "192.168.1.52",
  ]);
});

test.each([
  ["a word is missing", "küche radio"],
  ["a part of an IP address is none of a MAC address", "a48:3e7"],
  ["so few digits run across any MAC address", "3e7"],
])("no match: %s", (_, text) => expect(find(text)).toBeUndefined());
