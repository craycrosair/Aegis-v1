// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { keyboardProblems } from "../test/keyboardAudit";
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
});
