// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CommandPalette, type PaletteItem } from "./CommandPalette";

afterEach(cleanup);

function deferred() {
  let resolve: (items: PaletteItem[]) => void = () => undefined;
  const promise = new Promise<PaletteItem[]>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

const match = (id: number, q: string): PaletteItem => ({
  id: `exchange:${id}:${q}`,
  label: `GET shop.test/item/${id}`,
  icon: "history",
  section: "HTTP history",
  hint: "200",
});

describe("CommandPalette search", () => {
  it("asks once typing pauses, drops an older answer and lets a match be picked", async () => {
    const answers = new Map<string, ReturnType<typeof deferred>>();
    const search = vi.fn((q: string) => {
      const d = deferred();
      answers.set(q, d);
      return d.promise;
    });
    const onPick = vi.fn();
    render(
      <CommandPalette items={[]} search={search} onPick={onPick} onClose={() => undefined} />,
    );
    const input = screen.getByRole("combobox", { name: "Go to" });

    // Quick typing asks only for the last query.
    fireEvent.change(input, { target: { value: "adm" } });
    fireEvent.change(input, { target: { value: "admin" } });
    await waitFor(() => expect(search).toHaveBeenCalledTimes(1));
    expect(search).toHaveBeenCalledWith("admin");

    // The query changes before the answer arrives: the old answer is not shown.
    fireEvent.change(input, { target: { value: "admins" } });
    answers.get("admin")?.resolve([match(1, "admin")]);
    await waitFor(() => expect(search).toHaveBeenCalledWith("admins"));
    expect(screen.queryByRole("option", { name: /item\/1/ })).toBeNull();

    answers.get("admins")?.resolve([match(2, "admins")]);
    expect(await screen.findByRole("group", { name: "HTTP history" })).toBeTruthy();
    expect(screen.getByRole("option", { name: /GET shop\.test\/item\/2/ })).toBeTruthy();
    fireEvent.keyDown(input, { key: "Enter" });
    expect(onPick).toHaveBeenCalledWith("exchange:2:admins");
  });

  it("shows nothing for a failed lookup and does not ask for an empty query", async () => {
    const search = vi.fn(() => Promise.reject(new Error("no project")));
    render(
      <CommandPalette
        items={[{ id: "view:decoder", label: "Decoder", icon: "decoder", section: "Tools" }]}
        search={search}
        onPick={() => undefined}
        onClose={() => undefined}
      />,
    );
    const input = screen.getByRole("combobox", { name: "Go to" });
    await new Promise((r) => setTimeout(r, 200));
    expect(search).not.toHaveBeenCalled();
    fireEvent.change(input, { target: { value: "deco" } });
    await waitFor(() => expect(search).toHaveBeenCalledWith("deco"));
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.getAllByRole("option")).toHaveLength(1);
  });
});
