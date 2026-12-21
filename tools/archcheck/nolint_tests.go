package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
)

const testGosecNolintMsg = "//nolint:gosec is forbidden in *_test.go; test gosec rules are excluded in .golangci.yml, so remove this directive or narrow the exclusion there if a new rule ID is genuinely needed"

func checkTestGosecNolint(pf parsedFile, fset *token.FileSet, c *ast.Comment) (string, bool) {
	if !pf.isTest || !hasGosecNolintDirective(c.Text) {
		return "", false
	}
	pos := fset.Position(c.Pos())
	return fmt.Sprintf("%s:%d: %s", pf.rel, pos.Line, testGosecNolintMsg), true
}

func hasGosecNolintDirective(text string) bool {
	for _, loc := range nolintDirective.FindAllStringIndex(text, -1) {
		if nolintListContainsGosec(text[loc[1]:]) {
			return true
		}
	}
	return false
}

func nolintListContainsGosec(afterNolint string) bool {
	if len(afterNolint) == 0 || afterNolint[0] != ':' {
		return false
	}
	i := 1
	for {
		for i < len(afterNolint) && (afterNolint[i] == ' ' || afterNolint[i] == '\t') {
			i++
		}
		tokStart := i
		for i < len(afterNolint) && isNolintLinterChar(afterNolint[i]) {
			i++
		}
		if i == tokStart {
			return false
		}
		if strings.EqualFold(afterNolint[tokStart:i], "gosec") {
			return true
		}
		for i < len(afterNolint) && (afterNolint[i] == ' ' || afterNolint[i] == '\t') {
			i++
		}
		if i >= len(afterNolint) || afterNolint[i] != ',' {
			return false
		}
		i++
	}
}

func isNolintLinterChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}
