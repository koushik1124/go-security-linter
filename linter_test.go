package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// Helper to run scan logic and collect output for checks
func runLinterOnSource(source string) []string {
	var results []string
	fset := token.NewFileSet()
	fileAst, err := parser.ParseFile(fset, "test.go", source, parser.ParseComments)
	if err != nil {
		results = append(results, "Parse error")
		return results
	}
	reported := make(map[string]bool)
	// Inline copies of your check logic, replace `fmt.Printf` with `results = append(results, ...string...)` instead

	ast.Inspect(fileAst, func(n ast.Node) bool {
		// -- Example: Hardcoded Secret check --
		if vs, ok := n.(*ast.ValueSpec); ok {
			for i, name := range vs.Names {
				vname := strings.ToLower(name.Name)
				secretNames := []string{"password", "token", "tokens", "apikey", "secret", "secrets"}
				for _, sn := range secretNames {
					if strings.Contains(vname, sn) {
						if i < len(vs.Values) {
							if val, ok := vs.Values[i].(*ast.BasicLit); ok && val.Kind == token.STRING {
								pos := fset.Position(n.Pos())
								key := pos.String()
								if !reported[key] && !isSuppressed(fset, fileAst, n) {
									results = append(results, "[Hardcoded Secret] "+key)
									reported[key] = true
								}
							}
						}
					}
				}
			}
		}
		// Add similar logic for exec.Command and md5 rules
		return true
	})
	return results
}

// --- Example Test Cases ---

func TestHardcodedSecretDetected(t *testing.T) {
	src := `package main
var password = "testpw"
var tokens = "tok"`

	output := runLinterOnSource(src)
	if len(output) != 2 {
		t.Fatalf("Expected 2 detections, got %d: %v", len(output), output)
	}
}

func TestSuppressionForHardcodedSecret(t *testing.T) {
	src := `package main
// linter:ignore next-line
var password = "testpw"
var tokens = "tok"`
	output := runLinterOnSource(src)
	if len(output) != 1 {
		t.Fatalf("Expected 1 detection after suppression, got %d: %v", len(output), output)
	}
}

// Add similar tests for exec.Command, md5, and suppression on function calls
