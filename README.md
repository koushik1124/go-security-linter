Go Security Linter (Static Analysis Engine)

Project Overview

This project is a Command-Line Interface (CLI) application developed in GoLang that performs Static Application Security Testing (SAST) on Go source code. It analyzes the Abstract Syntax Tree (AST) to identify common security vulnerabilities and code quality issues, promoting secure development practices directly in the CI/CD pipeline.

The Linter features comprehensive logic for three distinct rules, along with a custom suppression mechanism.

🛠️ Technology Stack

Language: GoLang (v1.22+)

Core Libraries: go/ast, go/parser, go/token (used for low-level language analysis and AST traversal)

Testing: Go's native testing package with Golden File Testing implemented for reliable output validation.

Design: Object-Oriented Principles (OOD) and modular rule functions for extensibility.

🔬 Detected Security Rules (AST Traversal)

The analyzer inspects variable declarations, function calls, and package imports to flag the following high-risk issues:

1. Hardcoded Credentials (High Complexity Rule)

Vulnerability: Flags variable declarations (var, const, :=) where the variable name contains sensitive keywords (secret, password, token, key) and the assigned value is a literal string (a hardcoded secret).

Skill Demonstrated: Complex AST traversal and correlation of node attributes (Identifier Name vs. Literal Value).

2. Weak Cryptography Usage

Vulnerability: Detects the insecure import or usage of weak hashing algorithms like the crypto/md5 package, recommending stronger alternatives.

3. Command Injection Risk

Vulnerability: Flags direct usage of exec.Command calls without clear data sanitization context, indicating a potential risk for Command Injection if user input is used.

💻 How to Run the Analyzer

The tool is designed to be executed via CLI, making it suitable for both local development and automated SCM (Source Code Management) pipelines.

Prerequisites

GoLang (v1.22 or newer) installed and added to your system PATH.

Execution

To analyze a specific file, run the following command from the project root:

go run . <file-to-analyze.go>


Example:

go run . insecure_credentials.go


✅ Testing & Validation

This project employs a robust testing methodology that ensures the stability and accuracy of the analysis rules.

Golden File Testing: All rules are validated against "golden master" files located in the /testdata directory. The test compares the analyzer's live output byte-for-byte against the stored expected output.

Custom Flag Implementation: A custom -update flag is implemented in the test suite, allowing developers to easily regenerate the expected golden files when rule logic is intentionally changed:

# To generate/update the golden file:
go test -update

# To run all tests normally:
go test


📝 Developer Workflow & Suppression

The analyzer includes a usability feature common in commercial linters:

Suppression Comments: Developers can temporarily suppress a warning for a single line of code by adding a comment on the preceding line:

// linter:ignore next-line
const INSECURE_KEY = "I know this is bad" // The linter will ignore this line