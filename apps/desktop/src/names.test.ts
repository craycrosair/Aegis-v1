// @vitest-environment node
// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// A name someone typed or imported can hold a character that is not seen and
// changes how the rest reads, such as a right-to-left override. Every place
// that shows one passes it through `visibleText`. This reads the window's own
// source with its types, so a new place that forgets is found here.
import ts from "typescript";
import { describe, expect, it } from "vitest";

/** Fields of the engine's types that hold words or addresses from outside Aegis. */
const FIELDS =
  /^(name|title|comment|note|label|tag|host|path|path_prefix|host_pattern|pattern|replacement|url|domain|model|payloads)$/;
/** Aegis's own words in such a field: the app's name and the scanner's catalogue. */
const OWN = new Set(["AppInfo.name", "ScanIssueType.name"]);
const SHOWN_ATTRIBUTES = new Set(["title", "aria-label", "label", "alt"]);
/** What still gives the text it was called on. */
const KEEPS_TEXT = new Set(["slice", "trim", "split", "replace", "join", "toUpperCase", "toLowerCase"]);

function holdsText(type: ts.Type): boolean {
  if (type.isUnion()) return type.types.some(holdsText);
  return (type.flags & ts.TypeFlags.String) !== 0;
}

/** Whether what `node` holds reaches the screen as it is. */
function shownRaw(node: ts.Node): boolean {
  let from: ts.Node = node;
  for (let at = node.parent; at !== undefined; from = at, at = at.parent) {
    if (ts.isPropertyAccessExpression(at)) {
      if (!KEEPS_TEXT.has(at.name.text)) return false;
    } else if (ts.isCallExpression(at)) {
      if (at.expression !== from) return false;
    } else if (ts.isElementAccessExpression(at)) {
      if (at.expression !== from) return false;
    } else if (ts.isConditionalExpression(at)) {
      if (at.condition === from) return false;
    } else if (ts.isBinaryExpression(at)) {
      const kept = [
        ts.SyntaxKind.PlusToken,
        ts.SyntaxKind.QuestionQuestionToken,
        ts.SyntaxKind.BarBarToken,
        ts.SyntaxKind.AmpersandAmpersandToken,
      ];
      if (!kept.includes(at.operatorToken.kind)) return false;
    } else if (ts.isJsxAttribute(at)) {
      return SHOWN_ATTRIBUTES.has(at.name.getText());
    } else if (ts.isJsxExpression(at)) {
      if (!ts.isJsxAttribute(at.parent)) return true;
    } else if (ts.isArrowFunction(at)) {
      // A table's cell.
      return at.body === from && ts.isPropertyAssignment(at.parent) && at.parent.name.getText() === "render";
    } else if (
      !ts.isTemplateSpan(at) &&
      !ts.isTemplateExpression(at) &&
      !ts.isParenthesizedExpression(at) &&
      !ts.isNonNullExpression(at)
    ) {
      return false;
    }
  }
  return false;
}

/** Each place in `sources` that shows such a field as it is. */
function rawNames(program: ts.Program, sources: ts.SourceFile[]): string[] {
  const checker = program.getTypeChecker();
  const found: string[] = [];
  for (const source of sources) {
    const visit = (node: ts.Node) => {
      if (ts.isPropertyAccessExpression(node) && FIELDS.test(node.name.text) && shownRaw(node)) {
        const declared = checker.getSymbolAtLocation(node.name)?.declarations?.[0];
        const file = declared?.getSourceFile().fileName ?? "";
        const type = /\/bindings\/(\w+)\.ts$/.exec(file)?.[1];
        if (type !== undefined && !OWN.has(`${type}.${node.name.text}`) && holdsText(checker.getTypeAtLocation(node))) {
          const line = source.getLineAndCharacterOfPosition(node.getStart()).line + 1;
          found.push(`${source.fileName.replace(/^.*\/src\//, "")}:${line} ${node.getText()}`);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  return found;
}

describe("names from outside Aegis", () => {
  it("are shown with their hidden characters as codes", { timeout: 180_000 }, () => {
    const root = ts.sys.getCurrentDirectory();
    const config = ts.getParsedCommandLineOfConfigFile(`${root}/tsconfig.json`, {}, {
      ...ts.sys,
      onUnRecoverableConfigFileDiagnostic: (d) => {
        throw new Error(ts.flattenDiagnosticMessageText(d.messageText, "\n"));
      },
    });
    if (config === undefined) throw new Error("no tsconfig.json");
    // A sample beside the real files, so a check that finds nothing is not taken for a pass.
    const sample = `${root}/src/names.sample.tsx`;
    const text = [
      'import type { Project } from "./bindings/Project";',
      "export const Raw = ({ p }: { p: Project }) => <b title={`Open ${p.name}`}>{p.name}</b>;",
    ].join("\n");
    const host = ts.createCompilerHost(config.options);
    const { fileExists, readFile, getSourceFile } = host;
    host.fileExists = (f) => f === sample || fileExists(f);
    host.readFile = (f) => (f === sample ? text : readFile(f));
    host.getSourceFile = (f, ...rest) =>
      f === sample ? ts.createSourceFile(f, text, ts.ScriptTarget.Latest, true) : getSourceFile(f, ...rest);
    const program = ts.createProgram([...config.fileNames, sample], config.options, host);
    const sources = program
      .getSourceFiles()
      .filter((f) => f.fileName.startsWith(`${root}/src/`) && !/\/bindings\/|\.test\.tsx?$|\/test\//.test(f.fileName));
    expect(sources.length).toBeGreaterThan(80);
    expect(rawNames(program, sources)).toEqual(["names.sample.tsx:2 p.name", "names.sample.tsx:2 p.name"]);
  });
});
