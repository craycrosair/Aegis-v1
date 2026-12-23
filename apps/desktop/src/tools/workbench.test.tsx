// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useState } from "react";
import { afterEach, describe, expect, it } from "vitest";
import { apply, DecodeError, smartDecode, TRANSFORMS } from "./codec";
import { keyboardProblems } from "../test/keyboardAudit";
import { ComparerView, EMPTY_COMPARER, changeRuns, takeIntoComparer, type ComparerItems } from "./ComparerView";
import { DecoderView } from "./DecoderView";
import { diff, MAX_CELLS, tokenize, TooLargeError } from "./diff";

afterEach(cleanup);

describe("codec", () => {
  it("round-trips every encoder through its decoder, including non-ASCII text", async () => {
    const text = "a b&c<d>\"e'/?=ü€😀";
    const pairs: Array<[Parameters<typeof apply>[0], Parameters<typeof apply>[0]]> = [
      ["url-encode", "url-decode"],
      ["url-encode-all", "url-decode"],
      ["base64-encode", "base64-decode"],
      ["base64url-encode", "base64url-decode"],
      ["html-encode", "html-decode"],
      ["hex-encode", "hex-decode"],
      ["unicode-escape", "unicode-unescape"],
    ];
    for (const [enc, dec] of pairs) {
      expect(await apply(dec, await apply(enc, text)), enc).toBe(text);
    }
  });

  it("produces known values", async () => {
    expect(await apply("base64-encode", "hello")).toBe("aGVsbG8=");
    expect(await apply("base64url-encode", "ÿþ")).toBe("w7_Dvg");
    expect(await apply("url-encode-all", "a/")).toBe("%61%2F");
    expect(await apply("hex-encode", "AB")).toBe("4142");
    expect(await apply("html-decode", "&lt;&#60;&#x3C;&amp;&bogus;")).toBe("<<<&&bogus;");
    expect(await apply("url-decode", "a+b%20c")).toBe("a b c");
    expect(await apply("sha256", "abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(await apply("sha1", "abc")).toBe("a9993e364706816aba3e25717850c26c9cd0d89d");
  });

  it("reports text that cannot be decoded instead of guessing", async () => {
    await expect(apply("base64-decode", "a$b=")).rejects.toBeInstanceOf(DecodeError);
    await expect(apply("hex-decode", "abc")).rejects.toBeInstanceOf(DecodeError);
    await expect(apply("hex-decode", "ff")).rejects.toThrow("not valid UTF-8");
    await expect(apply("url-decode", "%E0%A4%A")).rejects.toBeInstanceOf(DecodeError);
  });

  it("smart decode picks the decoder that matches", async () => {
    expect(await smartDecode("a%2Fb")).toEqual({ transform: "url-decode", result: "a/b" });
    expect(await smartDecode("aGVsbG8gd29ybGQ=")).toEqual({ transform: "base64-decode", result: "hello world" });
    expect(await smartDecode("&lt;b&gt;")).toEqual({ transform: "html-decode", result: "<b>" });
    expect(await smartDecode("68656c6c6f")).toEqual({ transform: "hex-decode", result: "hello" });
    expect(await smartDecode("plain words")).toBeNull();
    expect(await smartDecode("")).toBeNull();
  });

  it("lists every transform once", () => {
    const ids = TRANSFORMS.map((t) => t.id);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

describe("diff", () => {
  it("finds changed lines and keeps the common parts", () => {
    const result = diff("GET / HTTP/1.1\nHost: a\nX: 1", "GET / HTTP/1.1\nHost: b\nX: 1", "lines");
    expect(result.parts).toEqual([
      { kind: "same", text: "GET / HTTP/1.1" },
      { kind: "added", text: "Host: b" },
      { kind: "removed", text: "Host: a" },
      { kind: "same", text: "X: 1" },
    ]);
    expect([result.added, result.removed, result.same]).toEqual([1, 1, 2]);
  });

  it("compares words and joins runs of the same kind", () => {
    const result = diff("role=user id=7", "role=admin id=7", "words");
    expect(result.added).toBe(1);
    expect(result.removed).toBe(1);
    expect(result.parts.map((p) => p.text).join("")).toContain("id=7");
  });

  it("treats CRLF and LF lines alike and handles empty sides", () => {
    expect(tokenize("a\r\nb", "lines")).toEqual(["a", "b"]);
    expect(diff("", "x", "lines").added).toBe(1);
    expect(diff("x", "", "lines").removed).toBe(1);
  });

  it("refuses inputs too large to compare rather than freezing", () => {
    const side = Math.ceil(Math.sqrt(MAX_CELLS)) + 1;
    const a = Array.from({ length: side }, (_, i) => `a${i}`).join("\n");
    const b = Array.from({ length: side }, (_, i) => `b${i}`).join("\n");
    expect(() => diff(a, b, "lines")).toThrow(TooLargeError);
  });
});

describe("DecoderView", () => {
  it("chains transforms into new panes and redoes them when the input changes", async () => {
    render(<DecoderView />);
    fireEvent.change(screen.getByLabelText("Text of pane 1"), { target: { value: "hi" } });
    fireEvent.change(screen.getByLabelText("Transform for pane 1"), { target: { value: "base64-encode" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply to pane 1" }));
    await waitFor(() => expect((screen.getByLabelText("Text of pane 2") as HTMLTextAreaElement).value).toBe("aGk="));
    fireEvent.change(screen.getByLabelText("Text of pane 1"), { target: { value: "ok" } });
    await waitFor(() => expect((screen.getByLabelText("Text of pane 2") as HTMLTextAreaElement).value).toBe("b2s="));
  });

  it("shows why text could not be decoded", async () => {
    render(<DecoderView />);
    fireEvent.change(screen.getByLabelText("Text of pane 1"), { target: { value: "zz" } });
    fireEvent.change(screen.getByLabelText("Transform for pane 1"), { target: { value: "hex-decode" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply to pane 1" }));
    expect((await screen.findByRole("alert")).textContent).toContain("not valid hex");
    expect(screen.queryByLabelText("Text of pane 2")).toBeNull();
  });

  it("applies with Ctrl+Enter and hands focus to each new pane, and back on removal", async () => {
    render(<DecoderView />);
    const first = screen.getByLabelText("Text of pane 1");
    fireEvent.change(first, { target: { value: "hi" } });
    fireEvent.change(screen.getByLabelText("Transform for pane 1"), { target: { value: "base64-encode" } });
    fireEvent.keyDown(first, { key: "Enter", ctrlKey: true });
    await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText("Text of pane 2")));
    expect((document.activeElement as HTMLTextAreaElement).value).toBe("aGk=");
    expect(keyboardProblems(document.body)).toEqual([]);
    fireEvent.click(screen.getByRole("button", { name: "Remove pane 2" }));
    expect(screen.queryByLabelText("Text of pane 2")).toBeNull();
    expect(document.activeElement).toBe(screen.getByLabelText("Text of pane 1"));
  });
});

function ComparerHarness(props: { initial: ComparerItems }) {
  const [items, setItems] = useState(props.initial);
  return <ComparerView items={items} onChange={setItems} />;
}

describe("Comparer", () => {
  it("fills the first empty item, then the second", () => {
    const one = takeIntoComparer(EMPTY_COMPARER, { label: "#1 request", text: "A" });
    expect(one.a.text).toBe("A");
    const two = takeIntoComparer(one, { label: "#2 request", text: "B" });
    expect([two.a.text, two.b.text]).toEqual(["A", "B"]);
    expect(takeIntoComparer(two, { label: "#3", text: "C" }).b.text).toBe("C");
  });

  it("shows the counts of changed lines and swaps the items", () => {
    render(
      <ComparerHarness initial={{ a: { label: "#1", text: "a\nb" }, b: { label: "#2", text: "a\nc" } }} />,
    );
    const summary = screen.getByRole("status");
    expect(summary.textContent).toContain("−1");
    expect(summary.textContent).toContain("+1");
    fireEvent.click(screen.getByRole("button", { name: "Swap" }));
    expect((screen.getByLabelText("Item 1") as HTMLTextAreaElement).value).toBe("a\nc");
    fireEvent.click(screen.getByRole("button", { name: "Clear both" }));
    expect((screen.getByLabelText("Item 1") as HTMLTextAreaElement).value).toBe("");
  });

  it("shows a difference that is not seen as its code, and compares the real text", () => {
    const items = (b: string) => ({ a: { label: "", text: "id=ab\nx" }, b: { label: "", text: b } });
    render(<ComparerHarness initial={items("id=a\u200bb\nx")} />);
    const shown = () => screen.getByRole("region", { name: "Differences" }).textContent;
    expect(shown()).toContain("Only in item 2: id=a\\u{200B}b");
    fireEvent.click(screen.getByRole("button", { name: "Words" }));
    expect(shown()).toContain("id=a\\u{200B}b");
    expect(shown()).not.toContain("\u200b");
    cleanup();
    // The code written out is another text than the character it stands for.
    render(<ComparerHarness initial={{ a: { label: "", text: "a\u200bb" }, b: { label: "", text: "a\\u{200B}b" } }} />);
    expect(screen.getByRole("status").textContent).toContain("−1");
  });

  it("groups a removal and its replacement into one change", () => {
    const parts = diff("a\nb\nc\nd", "a\nB\nc\nD", "lines").parts;
    expect(changeRuns(parts).filter((r) => r !== null)).toEqual([0, 0, 1, 1]);
  });

  it("steps through the changes with N and P, and with the buttons", () => {
    render(
      <ComparerHarness initial={{ a: { label: "", text: "a\nb\nc\nd" }, b: { label: "", text: "a\nB\nc\nD" } }} />,
    );
    const view = screen.getByRole("region", { name: "Differences" });
    expect(screen.getByText("2 changes")).toBeTruthy();
    expect(keyboardProblems(document.body)).toEqual([]);
    fireEvent.keyDown(view, { key: "n" });
    expect(screen.getByText("Change 1 of 2")).toBeTruthy();
    // Both halves of the first change are marked, and nothing else.
    const marked = [...view.querySelectorAll(".is-current")].map((el) => el.textContent ?? "").join("|");
    expect(marked).toContain("Only in item 1: b");
    expect(marked).toContain("Only in item 2: B");
    expect(marked).not.toContain("D");
    fireEvent.keyDown(view, { key: "n" });
    expect(screen.getByText("Change 2 of 2")).toBeTruthy();
    // It wraps round.
    fireEvent.keyDown(view, { key: "n" });
    expect(screen.getByText("Change 1 of 2")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Previous change" }));
    expect(screen.getByText("Change 2 of 2")).toBeTruthy();
    // Plain letters in the items still type; only the differences pane listens.
    fireEvent.keyDown(screen.getByLabelText("Item 1"), { key: "n" });
    expect(screen.getByText("Change 2 of 2")).toBeTruthy();
  });
});

describe("Decoder while a pane cannot be read (U-20)", () => {
  it("keeps the panes below as waiting and follows again once it can", async () => {
    render(<DecoderView />);
    const pane = (n: number) => screen.getByLabelText(`Text of pane ${n}`) as HTMLTextAreaElement;
    fireEvent.change(pane(1), { target: { value: "aGVsbG8=" } });
    fireEvent.change(screen.getByLabelText("Transform for pane 1"), { target: { value: "base64-decode" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply to pane 1" }));
    await waitFor(() => expect(pane(2).value).toBe("hello"));
    fireEvent.change(screen.getByLabelText("Transform for pane 2"), { target: { value: "hex-encode" } });
    fireEvent.click(screen.getByRole("button", { name: "Apply to pane 2" }));
    await waitFor(() => expect(pane(3).value).toBe("68656c6c6f"));

    fireEvent.change(pane(1), { target: { value: "aGVsbG8$" } });
    await screen.findByRole("alert");
    expect(pane(2).value).toBe("hello");
    expect(pane(2).readOnly).toBe(true);
    expect(pane(3).value).toBe("68656c6c6f");
    expect(screen.getAllByText(/^Waiting: a pane above/)).toHaveLength(2);
    expect((screen.getByRole("button", { name: "Apply to pane 2" }) as HTMLButtonElement).disabled).toBe(true);

    fireEvent.change(pane(1), { target: { value: "Ynll" } });
    await waitFor(() => expect(pane(3).value).toBe("627965"));
    expect(pane(2).value).toBe("bye");
    expect(screen.queryByText(/^Waiting: a pane above/)).toBeNull();
  });
});
