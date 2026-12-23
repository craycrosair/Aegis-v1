// @vitest-environment node
// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//
// A name someone typed or imported can hold a character that is not seen and
// changes how the rest reads, such as a right-to-left override. Every place
// that shows one passes it through `visibleName`, or through `visibleText`
// where nothing hidden may stay: hosts, paths, messages and approvals. This
// reads the window's own source with its types and follows such a field from
// the engine's types (`bindings/`) to the screen: directly, through a variable,
// through destructuring, and through a prop of one of the window's components.
//
// What it does not see, and a reviewer must: text that does not come from a
// field in FIELDS (a file's name, a header cut out of a message, a compared
// text), what a function returns, state set from such a field, objects the
// window builds itself, and which of the two functions a place should use.
import ts from "typescript";
import { describe, expect, it } from "vitest";

/** Fields of the engine's types that hold words or addresses from outside Aegis. */
const FIELDS =
  /^(name|title|comment|note|label|tag|tags|host|path|path_prefix|host_pattern|pattern|replacement|url|domain|model|payloads)$/;
/** Aegis's own words in such a field: the app's name and the scanner's catalogue. */
const OWN = new Set(["AppInfo.name", "ScanIssueType.name"]);
const SHOWN_ATTRIBUTES = new Set(["title", "aria-label", "aria-description", "label", "alt", "placeholder"]);
/** What still gives the text it was called on. */
const KEEPS_TEXT = new Set(["slice", "trim", "split", "replace", "join", "toUpperCase", "toLowerCase", "toString"]);
const KEPT_OPERATORS = new Set([
  ts.SyntaxKind.PlusToken,
  ts.SyntaxKind.QuestionQuestionToken,
  ts.SyntaxKind.BarBarToken,
  ts.SyntaxKind.AmpersandAmpersandToken,
]);

/** Text, or a list of texts. */
function holdsText(checker: ts.TypeChecker, type: ts.Type): boolean {
  if (type.isUnion()) return type.types.some((t) => holdsText(checker, t));
  if ((type.flags & ts.TypeFlags.String) !== 0) return true;
  const item = checker.isArrayType(type) ? checker.getTypeArguments(type as ts.TypeReference)[0] : undefined;
  return item !== undefined && holdsText(checker, item);
}

/** Where what `node` holds goes as it is: to the screen, or on into a variable or a prop. */
function goesTo(checker: ts.TypeChecker, node: ts.Node): "screen" | ts.Symbol | null {
  let from: ts.Node = node;
  for (let at = node.parent; at !== undefined; from = at, at = at.parent) {
    if (ts.isPropertyAccessExpression(at)) {
      if (!KEEPS_TEXT.has(at.name.text)) return null;
    } else if (ts.isCallExpression(at)) {
      if (at.expression !== from && at.expression.getText() !== "String") return null;
    } else if (ts.isElementAccessExpression(at)) {
      if (at.expression !== from) return null;
    } else if (ts.isConditionalExpression(at)) {
      if (at.condition === from) return null;
    } else if (ts.isBinaryExpression(at)) {
      if (at.operatorToken.kind === ts.SyntaxKind.EqualsToken)
        return at.right === from && at.left.getText() === "document.title" ? "screen" : null;
      if (!KEPT_OPERATORS.has(at.operatorToken.kind)) return null;
    } else if (ts.isVariableDeclaration(at)) {
      return ts.isIdentifier(at.name) ? (checker.getSymbolAtLocation(at.name) ?? null) : null;
    } else if (ts.isJsxAttribute(at)) {
      const name = at.name.getText();
      if (SHOWN_ATTRIBUTES.has(name)) return "screen";
      // A prop of the window's own component goes on inside it.
      if (/^[a-z]/.test(at.parent.parent.tagName.getText())) return null;
      return checker.getContextualType(at.parent)?.getNonNullableType().getProperty(name) ?? null;
    } else if (ts.isJsxExpression(at)) {
      if (!ts.isJsxAttribute(at.parent)) return "screen";
    } else if (ts.isArrowFunction(at)) {
      // A table's cell.
      const cell = at.body === from && ts.isPropertyAssignment(at.parent) && at.parent.name.getText() === "render";
      return cell ? "screen" : null;
    } else if (
      !ts.isTemplateSpan(at) &&
      !ts.isTemplateExpression(at) &&
      !ts.isArrayLiteralExpression(at) &&
      !ts.isParenthesizedExpression(at) &&
      !ts.isNonNullExpression(at)
    ) {
      return null;
    }
  }
  return null;
}

/** Each place in `sources` that shows such a field as it is. */
function rawNames(program: ts.Program, sources: ts.SourceFile[]): string[] {
  const checker = program.getTypeChecker();
  /** Whether `symbol` is one of FIELDS in the engine's types. */
  const outside = (symbol: ts.Symbol | undefined): boolean => {
    const file = symbol?.declarations?.[0]?.getSourceFile().fileName ?? "";
    const type = /\/bindings\/(\w+)\.ts$/.exec(file)?.[1];
    return type !== undefined && FIELDS.test(symbol?.name ?? "") && !OWN.has(`${type}.${symbol?.name}`);
  };
  // Every use of every variable and field, by what it names.
  const uses = new Map<ts.Symbol, ts.Node[]>();
  const starts: ts.Node[] = [];
  /** Variables that a prop or field was taken apart into. */
  const taken = new Map<ts.Symbol, ts.Symbol[]>();
  // Variables and props that hold such a field.
  const carried: ts.Symbol[] = [];
  for (const source of sources) {
    const visit = (node: ts.Node) => {
      const field = ts.isPropertyAccessExpression(node);
      if (field || (ts.isIdentifier(node) && !ts.isPropertyAccessExpression(node.parent))) {
        const symbol = checker.getSymbolAtLocation(field ? node.name : node);
        if (symbol !== undefined) uses.set(symbol, [...(uses.get(symbol) ?? []), node]);
        if (field && outside(symbol)) starts.push(node);
      } else if (ts.isIdentifier(node) && ts.isPropertyAccessExpression(node.parent) && node.parent.expression === node) {
        const symbol = checker.getSymbolAtLocation(node);
        if (symbol !== undefined) uses.set(symbol, [...(uses.get(symbol) ?? []), node]);
      } else if (ts.isBindingElement(node) && ts.isIdentifier(node.name)) {
        const key = (node.propertyName ?? node.name).getText();
        const symbol = checker.getSymbolAtLocation(node.name);
        const read = checker.getTypeAtLocation(node.parent).getProperty(key);
        // A prop taken apart in the component's own arguments is still that prop.
        if (symbol !== undefined && read !== undefined) {
          if (outside(read)) carried.push(symbol);
          else taken.set(read, [...(taken.get(read) ?? []), symbol]);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  const found = new Set<string>();
  const seen = new Set<ts.Symbol>(carried);
  const follow = (node: ts.Node) => {
    if (!holdsText(checker, checker.getTypeAtLocation(node))) return;
    const to = goesTo(checker, node);
    if (to === "screen") {
      const source = node.getSourceFile();
      const line = source.getLineAndCharacterOfPosition(node.getStart()).line + 1;
      found.add(`${source.fileName.replace(/^.*\/src\//, "")}:${line} ${node.getText()}`);
    } else if (to !== null && !seen.has(to)) {
      seen.add(to);
      carried.push(to);
    }
  };
  starts.forEach(follow);
  for (let i = 0; i < carried.length; i += 1) {
    const symbol = carried[i];
    if (symbol === undefined) continue;
    for (const local of taken.get(symbol) ?? []) {
      if (!seen.has(local)) {
        seen.add(local);
        carried.push(local);
      }
    }
    (uses.get(symbol) ?? []).forEach(follow);
  }
  return [...found].sort();
}

/** What the check must find, so that finding nothing in the real files means something. */
const SAMPLE = `import type { Project } from "./bindings/Project";
import { visibleName } from "./tools/text";
export const Direct = ({ p }: { p: Project }) => <b title={\`Open \${p.name}\`}>x</b>;
export const Child = ({ p }: { p: Project }) => <b>{String(p.name).trim()}</b>;
export const Joined = ({ p }: { p: Project }) => <b>{[p.name, "x"].join()}</b>;
export const Hint = ({ p }: { p: Project }) => <input placeholder={p.name} />;
export const Variable = ({ p }: { p: Project }) => { const n = p.name; return <b>{n}</b>; };
export const Apart = ({ p }: { p: Project }) => { const { name: m } = p; return <b>{m}</b>; };
const Row = (props: { words: string }) => <b>{props.words}</b>;
const Cell = ({ said }: { said: string }) => <b>{said}</b>;
export const Passed = ({ p }: { p: Project }) => <><Row words={p.name} /><Cell said={p.name} /></>;
export const Window = (p: Project) => { document.title = p.name; };
const Safe = (props: { safe: string }) => <b>{visibleName(props.safe)}</b>;
export const Fine = ({ p }: { p: Project }) => <Safe key={p.name} safe={p.name} />;
`;
const SAMPLE_RAW = ["10 said", "12 p.name", "3 p.name", "4 p.name", "5 p.name", "6 p.name", "7 n", "8 m", "9 props.words"];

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
    const sample = `${root}/src/names.sample.tsx`;
    const text = SAMPLE;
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
    const found = rawNames(program, sources);
    const inSample = (f: string) => f.startsWith("names.sample.tsx:");
    expect(found.filter(inSample).map((f) => f.replace("names.sample.tsx:", ""))).toEqual(SAMPLE_RAW);
    expect(found.filter((f) => !inSample(f))).toEqual([]);
  });
});
