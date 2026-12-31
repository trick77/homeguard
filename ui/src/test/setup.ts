// vitest setupFiles entry (vite.config.ts `test.setupFiles`): jest-dom's matchers on vitest's `expect`.
// Testing Library's cleanup runs by itself between tests (test.globals).
import "@testing-library/jest-dom/vitest";
import { configure } from "@testing-library/react";

// A hang guard: findBy* and waitFor must not fail because a loaded machine is slow.
configure({ asyncUtilTimeout: 30_000 });

// jsdom knows the element, not its methods.
HTMLDialogElement.prototype.showModal = function () {
  this.open = true;
};
HTMLDialogElement.prototype.close = function () {
  this.open = false;
};

// jsdom loads neither pictures nor fonts: both are there at once.
HTMLImageElement.prototype.decode = () => Promise.resolve();
Object.defineProperty(document, "fonts", {
  value: { load: () => Promise.resolve([]) },
});
