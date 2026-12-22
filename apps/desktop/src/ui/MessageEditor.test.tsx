// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { keyboardProblems } from "../test/keyboardAudit";
import { HttpView } from "./HttpView";
import { HEX_LIMIT_BYTES, MessageEditor, findAll, hexDump, prettyMessage } from "./MessageEditor";

afterEach(cleanup);

function Harness(props: { initial: string; onRun?: () => void }) {
  const [text, setText] = useState(props.initial);
  return <MessageEditor label="Request text" value={text} onChange={setText} onRun={props.onRun} dirty={text !== props.initial} />;
}

describe("MessageEditor", () => {
  it("is at least ten lines, keeps Enter as a newline, and runs on Ctrl+Enter", () => {
    const onRun = vi.fn();
    render(<Harness initial={"GET / HTTP/1.1\nHost: lab.test\n\n"} onRun={onRun} />);
    const text = screen.getByLabelText("Request text") as HTMLTextAreaElement;
    expect(text.rows).toBeGreaterThanOrEqual(10);
    // Enter is not taken by the editor: the browser inserts the newline.
    const enter = fireEvent.keyDown(text, { key: "Enter" });
    expect(enter).toBe(true);
    fireEvent.change(text, { target: { value: `${text.value}x\n` } });
    expect(text.value.endsWith("x\n")).toBe(true);
    expect(screen.getByText(/Edited/)).toBeTruthy();
    fireEvent.keyDown(text, { key: "Enter", ctrlKey: true });
    expect(onRun).toHaveBeenCalledTimes(1);
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("finds text with Ctrl+F, steps with Enter, and Esc returns to the text", () => {
    render(<Harness initial={"GET /a HTTP/1.1\nHost: a.test\nX-A: a\n\n"} />);
    const text = screen.getByLabelText("Request text") as HTMLTextAreaElement;
    fireEvent.keyDown(text, { key: "f", ctrlKey: true });
    const find = screen.getByRole("searchbox", { name: "Find" });
    fireEvent.change(find, { target: { value: "a.test" } });
    expect(screen.getByText("1 of 1")).toBeTruthy();
    fireEvent.keyDown(find, { key: "Enter" });
    expect(text.value.slice(text.selectionStart, text.selectionEnd)).toBe("a.test");
    fireEvent.change(find, { target: { value: "zz" } });
    expect(screen.getByText("No match")).toBeTruthy();
    fireEvent.keyDown(find, { key: "Escape" });
    expect(screen.queryByRole("searchbox")).toBeNull();
    expect(document.activeElement).toBe(text);
  });

  it("finds text after CRLF line ends where it is shown", () => {
    render(<Harness initial={"POST /a HTTP/1.1\r\nHost: a.test\r\n\r\none\r\ntwo\r\nMARKME\r\n"} />);
    const text = screen.getByLabelText("Request text") as HTMLTextAreaElement;
    fireEvent.keyDown(text, { key: "f", ctrlKey: true });
    const find = screen.getByRole("searchbox", { name: "Find" });
    fireEvent.change(find, { target: { value: "markme" } });
    fireEvent.keyDown(find, { key: "Enter" });
    expect(text.value.slice(text.selectionStart, text.selectionEnd)).toBe("MARKME");
  });

  it("shows Pretty and Hex as read-only text, never as markup", () => {
    render(<Harness initial={'POST / HTTP/1.1\n\n{"a":"<img src=x onerror=alert(1)>"}'} />);
    const views = screen.getByRole("group", { name: "Request text: view" });
    fireEvent.click(within(views).getByRole("button", { name: "Pretty" }));
    const pretty = screen.getByLabelText("Request text, pretty view");
    expect(pretty.textContent).toContain('"a": "<img src=x onerror=alert(1)>"');
    expect(pretty.querySelector("img")).toBeNull();
    fireEvent.click(within(views).getByRole("button", { name: "Hex" }));
    expect(screen.getByLabelText("Request text, hex view").textContent).toContain("00000000  50 4f 53 54");
    fireEvent.click(within(views).getByRole("button", { name: "Raw" }));
    expect(screen.getByLabelText("Request text")).toBeTruthy();
  });

  it("formats only JSON, caps the hex view and finds case-insensitively", () => {
    expect(prettyMessage("GET / HTTP/1.1\r\n\r\n[1,2]")).toBe("GET / HTTP/1.1\n\n[\n  1,\n  2\n]");
    expect(prettyMessage("a=b")).toBeNull();
    expect(hexDump(new Uint8Array([0x41, 0x00]))).toBe("00000000  41 00" + " ".repeat(42) + "  A.");
    expect(findAll("Aa aA", "aa")).toEqual([0, 3]);
    render(<MessageEditor label="Big" value={"x".repeat(HEX_LIMIT_BYTES + 10)} readOnly />);
    fireEvent.click(screen.getByRole("button", { name: "Hex" }));
    expect(screen.getByLabelText("Big, hex view").textContent).toContain("Showing the first 64 KB");
  });

  it("shows hidden characters as codes until the text is edited, and never changes the bytes", () => {
    const onChange = vi.fn();
    // An override that makes "gpj.exe" read as "exe.jpg", and a zero-width space.
    const spoof = "GET /file\u202Egpj.exe HTTP/1.1\nHost: lab\u200B.test\n\n";
    render(<MessageEditor label="Request text" value={spoof} onChange={onChange} />);
    const toggle = screen.getByRole("button", { name: "Request text: 2 non-printing, show them as codes" });
    expect(toggle.getAttribute("aria-pressed")).toBe("true");
    const coded = screen.getByLabelText("Request text, non-printing characters shown as codes");
    expect(coded.textContent).toBe("GET /file\\u{202E}gpj.exe HTTP/1.1\nHost: lab\\u{200B}.test\n\n");
    const text = screen.getByLabelText("Request text") as HTMLTextAreaElement;
    expect(text.hidden).toBe(true);
    // The text area keeps the bytes as they are.
    expect(text.value).toBe(spoof);

    // Focusing the coded view opens the text for editing; leaving it shows the codes again.
    fireEvent.focus(coded);
    expect(text.hidden).toBe(false);
    expect(screen.queryByLabelText("Request text, non-printing characters shown as codes")).toBeNull();
    fireEvent.change(text, { target: { value: `${spoof}x` } });
    expect(onChange).toHaveBeenCalledWith(`${spoof}x`);
    fireEvent.blur(text);
    expect(screen.getByLabelText("Request text, non-printing characters shown as codes")).toBeTruthy();

    // Off: the text as the browser draws it, with the count still on the toggle.
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-pressed")).toBe("false");
    expect(screen.queryByLabelText("Request text, non-printing characters shown as codes")).toBeNull();
    expect(text.hidden).toBe(false);
    expect(toggle.textContent).toContain("2 non-printing");
    expect(keyboardProblems(document.body)).toEqual([]);
  });

  it("keeps the text area for text with nothing hidden, and a read-only view stays coded", () => {
    const { unmount } = render(<MessageEditor label="Request text" value={"GET / HTTP/1.1\n"} onChange={vi.fn()} />);
    expect((screen.getByLabelText("Request text") as HTMLTextAreaElement).hidden).toBe(false);
    expect(screen.getByRole("button", { name: "Request text: show non-printing characters as codes" })).toBeTruthy();
    unmount();
    render(<MessageEditor label="Response text" value={"HTTP/1.1 200 OK\n\nab\u202Ecd"} readOnly />);
    const coded = screen.getByLabelText("Response text, non-printing characters shown as codes");
    fireEvent.focus(coded);
    expect(screen.getByLabelText("Response text, non-printing characters shown as codes")).toBeTruthy();
  });

  it("codes hidden characters in the read-only message view", () => {
    render(<HttpView raw={"GET /a\u202Eb HTTP/1.1\nX-Name: v\u200Bal\n\nbody\u2066"} label="Request" />);
    const view = screen.getByLabelText("Request");
    expect(view.textContent).toContain("GET /a\\u{202E}b HTTP/1.1");
    expect(view.textContent).toContain("X-Name: v\\u{200B}al");
    expect(view.textContent).toContain("body\\u{2066}");
    expect(view.querySelectorAll(".np-char")).toHaveLength(3);
  });
});
