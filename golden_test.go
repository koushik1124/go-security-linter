package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Define the custom -update flag (Must be a package-level variable)
var update = flag.Bool("update", false, "update golden files")

// TestMain runs before any tests and is required to parse custom flags.
func TestMain(m *testing.M) {
	flag.Parse()
	os.Exit(m.Run())
}

// captureScanFile executes the analyzer and captures stdout output.
func captureScanFile(filePath string) string {
	origStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	// Assuming your main analyzer logic is in a function called scanFile(filePath)
	scanFile(filePath)

	w.Close()
	out, _ := io.ReadAll(r)
	os.Stdout = origStdout
	return string(out)
}

// Normalizes output for stable comparison against golden files.
func normalize(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	return strings.Join(lines, "\n")
}

// Reusable function to execute golden file logic
func runGoldenTest(t *testing.T, inputPath string, goldenFileName string) {
	t.Helper() // Marks this function as a helper for better error reporting

	// 1. Define paths
	goldenFile := filepath.Join("testdata", goldenFileName)

	// 2. Get the actual output from the analyzer
	actualOutput := normalize(captureScanFile(inputPath))

	// 3. CHECK FOR UPDATE FLAG
	if *update {
		t.Logf("Updating golden file: %s", goldenFile)
		if err := os.WriteFile(goldenFile, []byte(actualOutput), 0644); err != nil {
			t.Fatalf("failed to update golden file: %v", err)
		}
		return
	}

	// 4. NORMAL COMPARISON MODE
	goldenBytes, err := os.ReadFile(goldenFile)
	if err != nil {
		t.Fatalf("could not read .golden file (%s). Run 'go test -update' to create it: %v", goldenFile, err)
	}

	expectedOutput := normalize(string(goldenBytes))
	if actualOutput != expectedOutput {
		t.Errorf("\nGolden file mismatch in %s!\nEXPECTED:\n%s\n\nACTUAL:\n%s\n", inputPath, expectedOutput, actualOutput)
	}
}

// Test case 1: Checks for Weak Crypto (MD5) and Command Injection (Exec)
func TestInsecureSampleGolden(t *testing.T) {
	// The golden file name corresponds to the input file content (which may contain multiple issues)
	runGoldenTest(t, "insecure_sample.go", "insecure_sample.golden")
}

// Test case 2: Checks specifically for the new Hardcoded Credentials rule
func TestHardcodedCredentialsGolden(t *testing.T) {
	runGoldenTest(t, "insecure_credentials.go", "insecure_credentials.golden")
}

// (Optional) Test case 3: Check a file that should pass with zero issues
func TestCleanSampleGolden(t *testing.T) {
	runGoldenTest(t, "clean_sample.go", "clean_sample.golden")
}
