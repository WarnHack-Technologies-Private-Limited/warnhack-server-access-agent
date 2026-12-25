//go:build !windows

package stack

// No candidates are registered off Windows.
//
// Deliberately empty rather than stubbed: a stack that reports itself available and then fails on
// every frame is worse than one that is absent, because it would count
// as a failed candidate rather than an inapplicable one. Candidates() returning nothing is the
// honest answer on a platform with no Windows desktop to capture.
//
// The shared runner logic in stack.go is still compiled and tested here against a fake source,
// which is where the pooling and drop policy are actually verified.
