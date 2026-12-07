package oracle_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

type pairwiseAxis struct {
	name   string
	values []string
}

// generatePairwiseCases builds a deterministic 2-wise (pairwise) covering array
// over axes, filtering out invalid combinations via validFn.
func generatePairwiseCases(axes []pairwiseAxis, validFn func([]string) bool) [][]string {

	type pairKey struct {
		a, b int
		va   string
		vb   string
	}

	// Enumerate all valid candidate tuples deterministically.
	var candidates [][]string
	cur := make([]string, len(axes))
	var build func(idx int)
	build = func(idx int) {

		if idx == len(axes) {
			if validFn(cur) {
				candidates = append(candidates, slices.Clone(cur))
			}

			return
		}

		for _, v := range axes[idx].values {
			cur[idx] = v
			build(idx + 1)
		}
	}

	build(0)

	// Collect all achievable pairs across valid candidates.
	uncovered := make(map[pairKey]struct{})
	for _, cand := range candidates {
		for i := range axes {
			for j := i + 1; j < len(axes); j++ {
				uncovered[pairKey{i, j, cand[i], cand[j]}] = struct{}{}
			}
		}
	}

	// Greedily select candidates covering the most uncovered pairs.
	var selected [][]string
	for len(uncovered) > 0 {
		bestIdx := -1
		bestGain := 0
		for idx, cand := range candidates {
			gain := 0
			for i := range axes {
				for j := i + 1; j < len(axes); j++ {
					if _, ok := uncovered[pairKey{i, j, cand[i], cand[j]}]; ok {
						gain++
					}
				}
			}

			if gain > bestGain {
				bestGain = gain
				bestIdx = idx
			}
		}

		if bestIdx < 0 || bestGain == 0 {
			break
		}

		chosen := candidates[bestIdx]
		selected = append(selected, chosen)
		for i := range axes {
			for j := i + 1; j < len(axes); j++ {
				delete(uncovered, pairKey{i, j, chosen[i], chosen[j]})
			}
		}
	}

	return selected
}

func TestPairwiseOracleCoverage(t *testing.T) {

	t.Parallel()

	goBin := buildGoCLI(t)

	t.Run("bgpq3_pairwise", func(t *testing.T) {

		t.Parallel()

		cBin := resolveCBinary(t)
		goBgpq3 := buildGoCLISymlink(t, goBin, "bgpq3")
		srv := setupOracleServer(t)

		axes := []pairwiseAxis{
			{name: "vendor", values: []string{"cisco", "ciscoxr", "juniper", "json", "bird", "openbgpd", "nokia", "nokiamd", "huawei"}},
			{name: "af", values: []string{"-4", "-6"}},
			{name: "agg", values: []string{"", "-A"}},
			{name: "maxlen", values: []string{"", "maxlen"}},
			{name: "target", values: []string{"AS-BASIC", "AS-TOP EXCEPT AS-STOP"}},
		}

		valid := func(tuple []string) bool {
			vendor, agg := tuple[0], tuple[2]
			// Juniper prefix-list does not support -A.
			return vendor != "juniper" || agg == ""
		}

		tuples := generatePairwiseCases(axes, valid)
		if len(tuples) < 15 {
			t.Fatalf("pairwise generator produced too few bgpq3 cases: %d", len(tuples))
		}

		for i, tuple := range tuples {
			name := fmt.Sprintf("case_%02d_%s", i, strings.Join(tuple, "_"))
			t.Run(name, func(t *testing.T) {

				t.Parallel()
				args := buildPairwiseArgs(srv.Addr(), tuple)
				cOut, cErr, cCode := runCLI(t, cBin, args, nil)
				goOut, goErr, goCode := runCLI(t, goBgpq3, args, nil)

				if cCode != 0 || goCode != 0 {
					t.Fatalf("args %v: cCode=%d cErr=%q goCode=%d goErr=%q", args, cCode, cErr, goCode, goErr)
				}

				if tuple[0] == "json" {
					assertJSONSemanticallyEqual(t, cOut, goOut)
					return
				}

				if goOut != cOut {
					t.Fatalf("args %v mismatch:\n--- C bgpq3 ---\n%s--- Go bgpq3 ---\n%s", args, cOut, goOut)
				}
			})
		}
	})

	t.Run("bgpq4_pairwise", func(t *testing.T) {

		t.Parallel()

		cBin := resolveBgpq4Binary(t, "BGPQ4_BIN", "bgpq4")
		goBgpq4 := buildGoCLISymlink(t, goBin, "bgpq4")
		srv := setupOracleServer(t)

		axes := []pairwiseAxis{
			{name: "vendor", values: []string{"cisco", "ciscoxr", "arista", "mikrotik6", "mikrotik7", "nokiasrl", "huaweixpl", "juniper", "json", "bird", "openbgpd"}},
			{name: "af", values: []string{"-4", "-6"}},
			{name: "agg", values: []string{"", "-A"}},
			{name: "maxlen", values: []string{"", "maxlen"}},
			{name: "target", values: []string{"AS-BASIC", "AS-TOP EXCEPT AS-STOP"}},
		}

		valid := func(tuple []string) bool {
			vendor, agg := tuple[0], tuple[2]
			return vendor != "juniper" || agg == ""
		}

		tuples := generatePairwiseCases(axes, valid)
		if len(tuples) < 20 {
			t.Fatalf("pairwise generator produced too few bgpq4 cases: %d", len(tuples))
		}

		for i, tuple := range tuples {
			name := fmt.Sprintf("case_%02d_%s", i, strings.Join(tuple, "_"))
			t.Run(name, func(t *testing.T) {

				t.Parallel()
				args := buildPairwiseArgs(srv.Addr(), tuple)
				cOut, cErr, cCode := runCLI(t, cBin, args, nil)
				goOut, goErr, goCode := runCLI(t, goBgpq4, args, nil)

				if cCode != 0 || goCode != 0 {
					t.Fatalf("args %v: cCode=%d cErr=%q goCode=%d goErr=%q", args, cCode, cErr, goCode, goErr)
				}

				if tuple[0] == "json" {
					assertJSONSemanticallyEqual(t, cOut, goOut)
					return
				}

				if goOut != cOut {
					t.Fatalf("args %v mismatch:\n--- C bgpq4 ---\n%s--- Go bgpq4 ---\n%s", args, cOut, goOut)
				}
			})
		}
	})
}

func buildPairwiseArgs(addr string, tuple []string) []string {

	vendor, family, agg, maxlen, target := tuple[0], tuple[1], tuple[2], tuple[3], tuple[4]
	args := []string{"-h", addr, family, "-l", "PW"}

	switch vendor {
	case "ciscoxr":
		args = append(args, "-X")

	case "arista":
		args = append(args, "-e")

	case "mikrotik6":
		args = append(args, "-K")

	case "mikrotik7":
		args = append(args, "-K7")

	case "nokiasrl":
		args = append(args, "-n2")

	case "huaweixpl":
		args = append(args, "-u")

	case "juniper":
		args = append(args, "-J")

	case "json":
		args = append(args, "-j")

	case "bird":
		args = append(args, "-b")

	case "openbgpd":
		args = append(args, "-B")

	case "nokia":
		args = append(args, "-N")

	case "nokiamd":
		args = append(args, "-n")

	case "huawei":
		args = append(args, "-U")
	}

	if agg != "" {
		args = append(args, agg)
	}

	if maxlen != "" {
		if family == "-6" {
			args = append(args, "-m", "48")
		} else {
			args = append(args, "-m", "24")
		}
	}

	return append(args, strings.Fields(target)...)
}
