import { fireEvent, render, screen, waitFor } from "@testing-library/react";

import { SetPassword, SignIn } from "./SignIn";

function stubFetch(status: number, error = "") {
  const stub = vi.fn(async (_path: string, _init: RequestInit) =>
    status === 204
      ? new Response(null, { status })
      : Response.json({ error }, { status }),
  );
  vi.stubGlobal("fetch", stub);
  return stub;
}

afterEach(() => vi.unstubAllGlobals());

const type = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
const press = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));

test("checks a new password before sending it", async () => {
  const stub = stubFetch(204);
  const done = vi.fn();
  render(<SetPassword onDone={done} />);
  type(/^New password/, "too short");
  press("Set password");
  expect(screen.getByRole("alert")).toHaveTextContent("at least 10 characters");
  type(/^New password/, "long enough");
  type("Repeat password", "long enoguh");
  press("Set password");
  expect(screen.getByRole("alert")).toHaveTextContent("do not match");
  expect(stub).not.toHaveBeenCalled();

  type("Repeat password", "long enough");
  press("Set password");
  await waitFor(() => expect(done).toHaveBeenCalledOnce());
  expect(stub).toHaveBeenCalledExactlyOnceWith(
    "/api/v1/auth/setup",
    expect.objectContaining({
      method: "POST",
      body: JSON.stringify({ password: "long enough" }),
    }),
  );
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("shows the server's message when setting fails", async () => {
  stubFetch(409, "a password exists already");
  render(<SetPassword onDone={vi.fn()} />);
  type(/^New password/, "long enough");
  type("Repeat password", "long enough");
  press("Set password");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "a password exists already",
  );
});

test.each([
  [401, "Wrong password."],
  [429, "Too many attempts."],
  [500, "server broke"],
])("explains a sign-in answered with %i", async (status, text) => {
  stubFetch(status, "server broke");
  const done = vi.fn();
  render(<SignIn onDone={done} />);
  type("Password", "guess");
  press("Sign in");
  expect(await screen.findByRole("alert")).toHaveTextContent(text);
  await waitFor(() =>
    expect(screen.getByRole("button", { name: "Sign in" })).toBeEnabled(),
  );
  expect(done).not.toHaveBeenCalled();
});

test("asks for a password when there is none", () => {
  const stub = stubFetch(204);
  render(<SignIn onDone={vi.fn()} />);
  press("Sign in");
  expect(screen.getByRole("alert")).toHaveTextContent("Enter the password.");
  expect(stub).not.toHaveBeenCalled();
});
