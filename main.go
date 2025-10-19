package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
)

// --- SUPPRESSION LOGIC (Good to Keep) ---
func isSuppressed(fset *token.FileSet, file *ast.File, node ast.Node) bool {
	if node == nil {
		return false
	}
	nodePos := fset.Position(node.Pos())
	// Find comments directly above or beside the node
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			commentPos := fset.Position(c.Pos())
			// Check the line before OR the same line (using line delta)
			if (commentPos.Line == nodePos.Line-1 || commentPos.Line == nodePos.Line) && strings.Contains(c.Text, "linter:ignore next-line") {
				return true
			}
		}
	}
	return false
}

// --- RULE 1: Weak Crypto (MD5) ---
func checkMD5Usage(n ast.Node, fset *token.FileSet, fileName string) {
	sel, ok := n.(*ast.SelectorExpr)
	if !ok {
		return
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return
	}
	if pkg.Name == "md5" {
		pos := fset.Position(n.Pos())
		fmt.Printf("[Weak Crypto] %s:%d:%d - Usage of 'md5' detected, consider stronger hashing\n", fileName, pos.Line, pos.Column)
	}
}

// --- RULE 2: Command Execution ---
func checkExecCommand(n ast.Node, fset *token.FileSet, fileName string) {
	call, ok := n.(*ast.CallExpr)
	if !ok {
		return
	}
	fun, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	pkg, ok := fun.X.(*ast.Ident)
	if !ok {
		return
	}
	// Flag if package is 'exec' AND function is 'Command'
	if pkg.Name == "exec" && fun.Sel.Name == "Command" {
		pos := fset.Position(n.Pos())
		fmt.Printf("[Cmd Injection] %s:%d:%d - Potential command injection risk detected via exec.Command\n", fileName, pos.Line, pos.Column)
	}
}

// --- RULE 3: Hardcoded Secrets (UPDATED to check all declarations) ---
func checkHardcodedSecrets(n ast.Node, fset *token.FileSet, fileName string) {
	secretNames := []string{"password", "token", "apikey", "secret", "key"}

	// Helper function to check if a declaration involves a hardcoded string secret
	checkValueSpec := func(vs *ast.ValueSpec) {
		for i, name := range vs.Names {
			vname := strings.ToLower(name.Name)
			// Check if the variable name contains a sensitive keyword
			isSecretName := false
			for _, sn := range secretNames {
				if strings.Contains(vname, sn) {
					isSecretName = true
					break
				}
			}

			if isSecretName {
				// Check if a value is assigned and if that value is a string literal (hardcoded)
				if i < len(vs.Values) {
					if val, ok := vs.Values[i].(*ast.BasicLit); ok && val.Kind == token.STRING {
						pos := fset.Position(n.Pos())
						fmt.Printf("[Hardcoded Secret] %s:%d:%d - Variable '%s' assigned a hardcoded secret\n", fileName, pos.Line, pos.Column, name.Name)
					}
				}
			}
		}
	}

	// Case 1: Variable declarations (var x = "y") and Global/const declarations (const z = "a")
	if genDecl, ok := n.(*ast.GenDecl); ok {
		for _, spec := range genDecl.Specs {
			if valueSpec, ok := spec.(*ast.ValueSpec); ok {
				checkValueSpec(valueSpec)
			}
		}
	}

	// Case 2: Short variable declarations inside functions (x := "y")
	if assign, ok := n.(*ast.AssignStmt); ok && assign.Tok == token.DEFINE {
		// This logic is complex because short assignment can be mixed types.
		// For simplicity, we reuse the ValueSpec concept to identify variables and strings.
		for i, lhs := range assign.Lhs {
			ident, ok := lhs.(*ast.Ident)
			if !ok {
				continue
			}
			name := strings.ToLower(ident.Name)

			isSecretName := false
			for _, sn := range secretNames {
				if strings.Contains(name, sn) {
					isSecretName = true
					break
				}
			}

			if isSecretName && i < len(assign.Rhs) {
				if rhs, ok := assign.Rhs[i].(*ast.BasicLit); ok && rhs.Kind == token.STRING {
					pos := fset.Position(n.Pos())
					fmt.Printf("[Hardcoded Secret] %s:%d:%d - Variable '%s' assigned a hardcoded secret\n", fileName, pos.Line, pos.Column, ident.Name)
				}
			}
		}
	}
}

// --- MAIN SCANNING FUNCTION (Used by Tests and Main) ---
func scanFile(filePath string) {
	fset := token.NewFileSet()
	src, err := os.ReadFile(filePath)
	if err != nil {
		// Printing the error here is what the golden test captures if the file is missing!
		fmt.Printf("Error reading %s: %v\n", filePath, err)
		return
	}
	fileAst, err := parser.ParseFile(fset, filePath, src, parser.ParseComments)
	if err != nil {
		fmt.Printf("Parse error in %s: %v\n", filePath, err)
		return
	}

	// Perform AST inspection with suppression check
	ast.Inspect(fileAst, func(n ast.Node) bool {
		if n != nil && !isSuppressed(fset, fileAst, n) {
			checkMD5Usage(n, fset, filePath)
			checkExecCommand(n, fset, filePath)
			checkHardcodedSecrets(n, fset, filePath)
		}
		return true
	})
}

func main() {
	fmt.Println("--- Go Security Linter (Static Analysis) ---")

	// If files are provided as arguments (e.g., 'go run . file1.go file2.go')
	if len(os.Args) > 1 {
		for _, path := range os.Args[1:] {
			scanFile(path)
		}
		return
	}

	// If no arguments are provided, scan all .go files in the current directory and subdirectories
	fmt.Println("No input files provided. Scanning current directory...")
	filepath.Walk(".", func(path string, info os.FileInfo, err error) error {
		// Ignore errors and ensure it's not a test file and has a .go extension
		if err == nil && !info.IsDir() && filepath.Ext(path) == ".go" && !strings.HasSuffix(path, "_test.go") {
			scanFile(path)
		}
		return nil
	})
}
