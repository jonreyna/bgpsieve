package main

import (
	"bytes"
	"strings"
)

func diffOutput(previous, current []byte) (bool, int, int) {

	if bytes.Equal(previous, current) {
		return false, 0, 0
	}

	prevCounts := countOutputLines(previous)
	curCounts := countOutputLines(current)
	added := 0
	removed := 0

	for line, curN := range curCounts {
		prevN := prevCounts[line]
		if curN > prevN {
			added += curN - prevN
		}
	}

	for line, prevN := range prevCounts {
		curN := curCounts[line]
		if prevN > curN {
			removed += prevN - curN
		}
	}

	return true, added, removed
}

func countOutputLines(data []byte) map[string]int {

	if len(data) == 0 {
		return nil
	}

	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil
	}

	counts := make(map[string]int)
	for line := range strings.SplitSeq(text, "\n") {
		counts[line]++
	}

	return counts
}
