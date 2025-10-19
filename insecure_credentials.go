package main

import "fmt"

const JWT_SECRET = "very-insecure-hardcoded-secret-key" // <-- Should be flagged
var API_TOKEN string = "ABC-123-XYZ-TOKEN"              // <-- Should be flagged

func example1() {
	// This should NOT be flagged because it's calculated/dynamic
	var safeKey = fmt.Sprintf("dynamic-%s", API_TOKEN)

	fmt.Println(JWT_SECRET, safeKey)
}
