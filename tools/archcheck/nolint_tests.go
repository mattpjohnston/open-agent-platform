package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
	"unicode"
)

const (
	testGosecNolintMsg   = "//nolint:gosec is forbidden in *_test.go; test gosec rules are excluded in .golangci.yml, so remove this directive or extend the _test.go exclusion there if a new rule ID is genuinely needed"
	testBlanketNolintMsg = "blanket //nolint is forbidden in *_test.go; name the specific non-gosec linter, and note that test gosec rules are excluded in .golangci.yml (remove this directive or extend the _test.go exclusion there if a new rule ID is genuinely needed)"
	testNosecMsg         = "#nosec is forbidden in *_test.go; test gosec rules are excluded in .golangci.yml, so remove this directive or extend the _test.go exclusion there if a new rule ID is genuinely needed"
)

func checkTestGosecNolint(pf parsedFile, fset *token.FileSet, c *ast.Comment) (string, bool) {
	if !pf.isTest {
		return "", false
	}
	msg, bad := classifyTestGosecComment(c.Text)
	if !bad {
		return "", false
	}
	pos := fset.Position(c.Pos())
	return fmt.Sprintf("%s:%d: %s", pf.rel, pos.Line, msg), true
}

func classifyTestGosecComment(text string) (string, bool) {
	body := text
	switch {
	case strings.HasPrefix(body, "//"):
		body = body[2:]
	case strings.HasPrefix(body, "/*"):
		body = strings.TrimSuffix(body[2:], "*/")
	default:
		return "", false
	}

	if hasNosecDirective(body) {
		return testNosecMsg, true
	}

	trimmed := strings.TrimLeftFunc(body, func(r rune) bool {
		return r == '/' || unicode.IsSpace(r)
	})
	if !strings.HasPrefix(trimmed, "nolint") {
		return "", false
	}
	rest := trimmed[len("nolint"):]
	if len(rest) > 0 && isNolintWordChar(rest[0]) {
		return "", false
	}
	if len(rest) == 0 || rest[0] != ':' {
		return testBlanketNolintMsg, true
	}

	listPart := rest[1:]
	if idx := strings.Index(listPart, "//"); idx >= 0 {
		listPart = listPart[:idx]
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimLeftFunc(listPart, unicode.IsSpace)), "all") {
		return testBlanketNolintMsg, true
	}

	hasGosec := false
	hasBlanket := false
	for _, raw := range strings.Split(listPart, ",") {
		name := strings.TrimSpace(raw)
		if sp := strings.IndexFunc(name, unicode.IsSpace); sp >= 0 {
			name = name[:sp]
		}
		switch {
		case name == "":
			hasBlanket = true
		case strings.EqualFold(name, "gosec"):
			hasGosec = true
		case strings.EqualFold(name, "all"):
			hasBlanket = true
		}
	}
	if hasGosec {
		return testGosecNolintMsg, true
	}
	if hasBlanket {
		return testBlanketNolintMsg, true
	}
	return "", false
}

func hasNosecDirective(body string) bool {
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimLeftFunc(line, func(r rune) bool {
			return r == '/' || r == '*' || unicode.IsSpace(r)
		})
		if strings.HasPrefix(strings.ToLower(trimmed), "#nosec") {
			rest := trimmed[len("#nosec"):]
			if len(rest) == 0 || !isNolintWordChar(rest[0]) {
				return true
			}
		}
	}
	return false
}

func isNolintWordChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}
