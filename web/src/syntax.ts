export type SyntaxTokenKind = "plain" | "kw" | "str" | "num" | "cmt" | "type" | "fn";

export interface SyntaxToken {
  kind: SyntaxTokenKind;
  text: string;
}

type LangFamily = "c_like" | "python" | "shell" | "yaml" | "json" | "css" | "markup" | "plain";

const KEYWORDS_BY_FAMILY: Record<LangFamily, ReadonlySet<string>> = {
  c_like: new Set([
    "async",
    "await",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "default",
    "defer",
    "else",
    "enum",
    "export",
    "extends",
    "false",
    "finally",
    "fn",
    "for",
    "from",
    "func",
    "function",
    "go",
    "if",
    "impl",
    "import",
    "in",
    "interface",
    "let",
    "loop",
    "map",
    "match",
    "mod",
    "mut",
    "new",
    "nil",
    "null",
    "package",
    "pub",
    "range",
    "readonly",
    "return",
    "select",
    "self",
    "static",
    "struct",
    "switch",
    "throw",
    "trait",
    "true",
    "try",
    "type",
    "typeof",
    "undefined",
    "unsafe",
    "use",
    "var",
    "void",
    "where",
    "while",
  ]),
  python: new Set([
    "and",
    "as",
    "assert",
    "async",
    "await",
    "break",
    "class",
    "continue",
    "def",
    "del",
    "elif",
    "else",
    "except",
    "False",
    "finally",
    "for",
    "from",
    "if",
    "import",
    "in",
    "is",
    "lambda",
    "None",
    "not",
    "or",
    "pass",
    "raise",
    "return",
    "True",
    "try",
    "while",
    "with",
    "yield",
  ]),
  shell: new Set([
    "case",
    "do",
    "done",
    "elif",
    "else",
    "esac",
    "export",
    "fi",
    "for",
    "function",
    "if",
    "in",
    "local",
    "readonly",
    "return",
    "set",
    "then",
    "unset",
    "while",
  ]),
  yaml: new Set(["true", "false", "null", "yes", "no"]),
  json: new Set(["true", "false", "null"]),
  css: new Set([
    "@layer",
    "@media",
    "@font-face",
    "@supports",
    "@container",
    "important",
    "var",
    "oklch",
    "light-dark",
  ]),
  markup: new Set(["doctype", "html", "head", "body", "script", "style", "meta", "link"]),
  plain: new Set(),
};

function detectLanguageFamily(filePath: string): LangFamily {
  const low = filePath.toLowerCase();
  const dot = low.lastIndexOf(".");
  const ext = dot >= 0 ? low.slice(dot + 1) : "";
  switch (ext) {
    case "ts":
    case "tsx":
    case "js":
    case "jsx":
    case "mjs":
    case "cjs":
    case "go":
    case "rs":
    case "c":
    case "h":
    case "cpp":
    case "java":
    case "swift":
      return "c_like";
    case "py":
      return "python";
    case "sh":
    case "bash":
    case "zsh":
      return "shell";
    case "yml":
    case "yaml":
    case "toml":
      return "yaml";
    case "json":
    case "jsonc":
    case "webmanifest":
      return "json";
    case "css":
    case "scss":
      return "css";
    case "html":
    case "xml":
    case "svg":
      return "markup";
    default:
      return "plain";
  }
}

const MAX_TOKENIZE_LEN = 1000;

/**
 * Deterministic, zero-dependency, strict-CSP syntax tokenizer for diff lines.
 * Preserves exact input characters with zero HTML injection.
 */
export function tokenizeCodeLine(line: string, filePath: string): SyntaxToken[] {
  if (!line) {
    return [];
  }
  if (line.length > MAX_TOKENIZE_LEN) {
    return [{ kind: "plain", text: line }];
  }
  const family = detectLanguageFamily(filePath);
  if (family === "plain") {
    return [{ kind: "plain", text: line }];
  }
  const keywords = KEYWORDS_BY_FAMILY[family];
  const tokens: SyntaxToken[] = [];
  let i = 0;

  const push = (kind: SyntaxTokenKind, text: string): void => {
    if (!text) return;
    const prev = tokens[tokens.length - 1];
    if (prev && prev.kind === kind) {
      prev.text += text;
    } else {
      tokens.push({ kind, text });
    }
  };

  while (i < line.length) {
    const ch = line[i];

    // Comments
    if (
      (family === "c_like" || family === "css") &&
      ch === "/" &&
      (line[i + 1] === "/" || line[i + 1] === "*")
    ) {
      if (line[i + 1] === "/") {
        push("cmt", line.slice(i));
        break;
      }
      const end = line.indexOf("*/", i + 2);
      const stop = end >= 0 ? end + 2 : line.length;
      push("cmt", line.slice(i, stop));
      i = stop;
      continue;
    }
    if ((family === "python" || family === "shell" || family === "yaml") && ch === "#") {
      push("cmt", line.slice(i));
      break;
    }

    // Strings
    if (ch === '"' || ch === "'" || (family === "c_like" && ch === "`")) {
      const quote = ch;
      let j = i + 1;
      while (j < line.length) {
        if (line[j] === "\\" && j + 1 < line.length) {
          j += 2;
          continue;
        }
        if (line[j] === quote) {
          j++;
          break;
        }
        j++;
      }
      push("str", line.slice(i, j));
      i = j;
      continue;
    }

    // Numbers
    if (ch >= "0" && ch <= "9" && (i === 0 || !/[A-Za-z0-9_$]/.test(line[i - 1]))) {
      let j = i + 1;
      while (j < line.length && /[0-9a-fA-FxXoObB._]/.test(line[j])) {
        j++;
      }
      push("num", line.slice(i, j));
      i = j;
      continue;
    }

    // Identifiers, keywords, types, functions
    if (/[A-Za-z_@]/.test(ch)) {
      let j = i + 1;
      while (j < line.length && /[A-Za-z0-9_-]/.test(line[j])) {
        if (line[j] === "-" && family !== "css" && family !== "yaml") {
          break;
        }
        j++;
      }
      const word = line.slice(i, j);
      if (keywords.has(word)) {
        push("kw", word);
      } else if (word[0] >= "A" && word[0] <= "Z" && word.length > 1 && /[a-z]/.test(word)) {
        push("type", word);
      } else if (line[j] === "(") {
        push("fn", word);
      } else {
        push("plain", word);
      }
      i = j;
      continue;
    }

    push("plain", ch);
    i++;
  }

  return tokens;
}
