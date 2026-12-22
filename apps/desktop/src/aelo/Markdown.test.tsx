// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
import { cleanup, render } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { keyboardProblems } from "../test/keyboardAudit";
import { Markdown, parseBlocks } from "./Markdown";

afterEach(cleanup);

const show = (text: string) => render(<Markdown text={text} />).container;

describe("Markdown in answers", () => {
  it("formats what models write", () => {
    const box = show(
      [
        "## Result",
        "The **admin** page is *open*, see `GET /admin`.",
        "",
        "1. First",
        "   - inner `x*y`",
        "2. Second",
        "",
        "> quoted",
        "",
        "| Path | Status |",
        "|------|:------:|",
        "| /a \\| b | 200 |",
        "",
        "```http",
        "GET / HTTP/1.1",
        "**not bold**",
        "```",
        "---",
        "Done",
      ].join("\n"),
    );
    expect(box.querySelector(".aelo-md-head")?.textContent).toBe("Result");
    expect(box.querySelector("strong")?.textContent).toBe("admin");
    expect(box.querySelector("em")?.textContent).toBe("open");
    expect(box.querySelector("p code")?.textContent).toBe("GET /admin");
    expect([...box.querySelectorAll("ol > li")]).toHaveLength(2);
    expect(box.querySelector("ol ul li code")?.textContent).toBe("x*y");
    expect(box.querySelector("blockquote")?.textContent).toBe("quoted");
    expect([...box.querySelectorAll("th")].map((c) => c.textContent)).toEqual(["Path", "Status"]);
    expect([...box.querySelectorAll("td")].map((c) => c.textContent)).toEqual(["/a | b", "200"]);
    expect(box.querySelector("pre")?.textContent).toBe("GET / HTTP/1.1\n**not bold**");
    expect(box.querySelector("hr")).not.toBeNull();
    expect(keyboardProblems(box)).toEqual([]);
  });

  it("never makes markup, a link or a load out of what was said", () => {
    const box = show(
      [
        '<img src="https://evil.test/a.png" onerror="alert(1)"><script>alert(1)</script>',
        "![logo](https://evil.test/track.png)",
        "[your bank](https://evil.test/login) and [x](javascript:alert(1))",
        "<iframe src=//evil.test></iframe>",
        "[ref]: https://evil.test/ref",
        "https://evil.test/plain",
      ].join("\n\n"),
    );
    expect(box.querySelectorAll("img, script, iframe, a, link, style, object, embed, svg, video, audio")).toHaveLength(0);
    for (const el of box.querySelectorAll("*")) {
      for (const name of ["src", "href", "srcset", "style"]) expect(el.hasAttribute(name)).toBe(false);
    }
    expect(box.textContent).toContain("<script>alert(1)</script>");
    expect(box.textContent).toContain("[Image, not loaded: logo]");
    // The words of a link never stand without where it points.
    expect(box.textContent).toContain("your bank (https://evil.test/login)");
    expect(box.textContent).toContain("x (javascript:alert(1)");
  });

  it("shows characters that hide or reorder text, wherever they are", () => {
    const rlo = String.fromCodePoint(0x202e);
    const box = show(`**a${rlo}b** \`c${rlo}\` [d${rlo}](e${rlo})\n\n- f${rlo}\n\n\`\`\`\ng${rlo}\n\`\`\``);
    expect(box.textContent).not.toContain(rlo);
    expect(box.textContent?.match(/\\u\{202E\}/g)).toHaveLength(6);
  });

  it("leaves ordinary text with marks in it alone", () => {
    const text = "2 * 3 * 4, snake_case_name, a ** b, [not a link], `open, price*, C:\\dir";
    expect(show(text).textContent).toBe(text);
    expect(document.querySelector("em, strong, code")).toBeNull();
    cleanup();
    expect(show("line one\nline two").querySelector("p")?.textContent).toBe("line one\nline two");
  });

  it("reads a list item with more lines than a call takes arguments (MD-1)", () => {
    const list = parseBlocks("- a\n" + "   b\n".repeat(250_000))[0];
    expect(list?.kind).toBe("list");
    // In the window an answer that long is plain text.
    const box = show("- a\n" + "   b\n".repeat(250_000));
    expect(box.querySelector("ul")).toBeNull();
    expect(box.querySelector("p")?.textContent?.startsWith("- a\n   b")).toBe(true);
  });

  it("shows an answer as plain text when formatting it fails", () => {
    const quiet = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const flat = vi.spyOn(String.prototype, "trimStart").mockImplementation(() => {
      throw new RangeError("Maximum call stack size exceeded");
    });
    let box: HTMLElement;
    try {
      box = render(
        <div>
          <Markdown text={"- **a**\n   b"} />
          <p id="rest">still here</p>
        </div>,
      ).container;
    } finally {
      flat.mockRestore();
      quiet.mockRestore();
    }
    expect(box.querySelector(".aelo-text")?.textContent).toBe("- **a**\n   b");
    expect(box.querySelector("#rest")).not.toBeNull();
  });

  it("closes a heading's marks", () => {
    expect(show("## Title ##").querySelector("p")?.textContent).toBe("Title");
    cleanup();
    expect(show("# C#").querySelector("p")?.textContent).toBe("C#");
  });

  it("stays quick on text made to be slow", () => {
    const started = performance.now();
    for (const piece of ["**a ", "[", "`", "_x_ ", "> ", "[a](", "| - ", "![", "* ", "``a "]) {
      show(piece.repeat(5_000));
      cleanup();
    }
    parseBlocks(`- a\n${"\n".repeat(150_000)}   b`);
    parseBlocks(`# a${" ".repeat(150_000)}b`);
    show(Array.from({ length: 400 }, (_, i) => `${" ".repeat(i)}- x`).join("\n"));
    expect(performance.now() - started).toBeLessThan(5_000);
  });
});
