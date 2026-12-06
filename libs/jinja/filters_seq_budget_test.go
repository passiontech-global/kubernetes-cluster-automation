// filters_seq_budget_test.go — Tier 5 adversarial tests verifying O(N^2)
// comparison-budget enforcement in unique, difference, and union for
// non-hashable inputs while preserving moderate/fast-path behavior.
package jinja

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSeqFilterComparisonBudget(t *testing.T) {
	makeMaps := func(offset, n int) *List {
		items := make([]any, n)
		for i := range n {
			items[i] = map[string]any{"id": int64(offset + i), "nested": []any{int64(offset + i)}}
		}
		return &List{items}
	}

	t.Run("unique_large_distinct_maps_fails_bounded", func(t *testing.T) {
		ctx := map[string]any{"items": makeMaps(0, 2500)}
		start := time.Now()
		_, err := renderBounded(t, "{{ items | unique | length }}", ctx)
		elapsed := time.Since(start)
		if err == nil || !strings.Contains(err.Error(), "budget exceeded") {
			t.Fatalf("unique(2500 maps) err = %v, want comparison budget exceeded", err)
		}
		if elapsed > budgetBailCeiling {
			t.Fatalf("unique(2500 maps) took %s, expected bounded bailout (<%s)", elapsed, budgetBailCeiling)
		}
		t.Logf("unique(2500 maps) bailed in %s: %v", elapsed, err)
	})

	t.Run("difference_large_distinct_maps_fails_bounded", func(t *testing.T) {
		ctx := map[string]any{
			"a": makeMaps(0, 2500),
			"b": makeMaps(10000, 2500),
		}
		start := time.Now()
		_, err := renderBounded(t, "{{ a | difference(b) | length }}", ctx)
		elapsed := time.Since(start)
		if err == nil || !strings.Contains(err.Error(), "budget exceeded") {
			t.Fatalf("difference(2500x2500 maps) err = %v, want comparison budget exceeded", err)
		}
		if elapsed > budgetBailCeiling {
			t.Fatalf("difference(2500x2500 maps) took %s, expected bounded bailout (<%s)", elapsed, budgetBailCeiling)
		}
		t.Logf("difference(2500x2500 maps) bailed in %s: %v", elapsed, err)
	})

	t.Run("union_large_distinct_maps_fails_bounded", func(t *testing.T) {
		ctx := map[string]any{
			"a": makeMaps(0, 1500),
			"b": makeMaps(1500, 1500),
		}
		start := time.Now()
		_, err := renderBounded(t, "{{ a | union(b) | length }}", ctx)
		elapsed := time.Since(start)
		if err == nil || !strings.Contains(err.Error(), "budget exceeded") {
			t.Fatalf("union(1500+1500 maps) err = %v, want comparison budget exceeded", err)
		}
		if elapsed > budgetBailCeiling {
			t.Fatalf("union(1500+1500 maps) took %s, expected bounded bailout (<%s)", elapsed, budgetBailCeiling)
		}
		t.Logf("union(1500+1500 maps) bailed in %s: %v", elapsed, err)
	})

	t.Run("moderate_non_string_int_inputs_succeed", func(t *testing.T) {
		ctx := map[string]any{
			"a": makeMaps(0, 200),
			"b": makeMaps(100, 200),
		}
		out, err := renderBounded(t, "{{ a | unique | length }}", ctx)
		if err != nil || out != "200" {
			t.Fatalf("moderate unique = (%q, %v), want (\"200\", nil)", out, err)
		}
		out, err = renderBounded(t, "{{ a | difference(b) | length }}", ctx)
		if err != nil || out != "100" {
			t.Fatalf("moderate difference = (%q, %v), want (\"100\", nil)", out, err)
		}
		out, err = renderBounded(t, "{{ a | union(b) | length }}", ctx)
		if err != nil || out != "300" {
			t.Fatalf("moderate union = (%q, %v), want (\"300\", nil)", out, err)
		}

		// Preserve mixed int/float numeric dedupe semantics (1 == 1.0).
		mixCtx := map[string]any{"mix": &List{[]any{int64(1), float64(1.0), int64(2)}}}
		out, err = renderBounded(t, "{{ mix | unique | length }}", mixCtx)
		if err != nil || out != "2" {
			t.Fatalf("mixed numeric unique = (%q, %v), want (\"2\", nil)", out, err)
		}
	})

	t.Run("difference_max_seq_elems_enforced", func(t *testing.T) {
		a := make([]any, maxSeqElems+1)
		for i := range a {
			a[i] = int64(i)
		}
		_, err := filterDifference(&List{a}, []any{&List{[]any{int64(-1)}}})
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("filterDifference > maxSeqElems err = %v, want exceeds error", err)
		}
	})

	t.Run("string_slices_500x50k_distinct_bounded_no_oom", func(t *testing.T) {
		const nSlices = 500
		const sliceLen = 50_000
		makeStrSlices := func(prefix string) *List {
			items := make([]any, nSlices)
			for i := range nSlices {
				s := make([]string, sliceLen)
				s[0] = fmt.Sprintf("%s-%d", prefix, i)
				for j := 1; j < sliceLen; j++ {
					s[j] = "pad"
				}
				items[i] = s
			}
			return &List{items}
		}

		itemsA := makeStrSlices("a")
		itemsB := makeStrSlices("b")

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		out, err := renderBounded(t, "{{ items | unique | length }}", map[string]any{"items": itemsA})
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		allocMiB := float64(after.TotalAlloc-before.TotalAlloc) / (1024 * 1024)
		if err != nil || out != "500" {
			t.Fatalf("unique(500x50k []string) = (%q, %v), want (\"500\", nil)", out, err)
		}
		if elapsed > budgetBailCeiling {
			t.Fatalf("unique(500x50k []string) took %s, expected <%s", elapsed, budgetBailCeiling)
		}
		if allocMiB > 32 {
			t.Fatalf("unique(500x50k []string) allocated %.2f MiB, expected low allocation (<32 MiB)", allocMiB)
		}

		start = time.Now()
		out, err = renderBounded(t, "{{ a | difference(b) | length }}", map[string]any{"a": itemsA, "b": itemsB})
		if err != nil || out != "500" {
			t.Fatalf("difference(500x50k []string) = (%q, %v), want (\"500\", nil)", out, err)
		}
		if time.Since(start) > budgetBailCeiling {
			t.Fatalf("difference(500x50k []string) took >%s", budgetBailCeiling)
		}

		start = time.Now()
		out, err = renderBounded(t, "{{ a | union(b) | length }}", map[string]any{"a": itemsA, "b": itemsB})
		if err == nil || !strings.Contains(err.Error(), "budget exceeded") {
			t.Fatalf("union(500+500x50k []string) = (%q, %v), want comparison budget exceeded", out, err)
		}
		if time.Since(start) > budgetBailCeiling {
			t.Fatalf("union(500+500x50k []string) took >%s", budgetBailCeiling)
		}
	})

	t.Run("string_slices_500x50k_shared_prefix_hits_budget_promptly", func(t *testing.T) {
		const nSlices = 500
		const sliceLen = 50_000
		makePrefixSlices := func(prefix string) *List {
			items := make([]any, nSlices)
			for i := range nSlices {
				s := make([]string, sliceLen)
				for j := range sliceLen - 1 {
					s[j] = "same"
				}
				s[sliceLen-1] = fmt.Sprintf("%s-%d", prefix, i)
				items[i] = s
			}
			return &List{items}
		}

		itemsA := makePrefixSlices("a")
		itemsB := makePrefixSlices("b")
		for _, tc := range []struct {
			name string
			tpl  string
			ctx  map[string]any
		}{
			{"unique", "{{ a | unique | length }}", map[string]any{"a": itemsA}},
			{"difference", "{{ a | difference(b) | length }}", map[string]any{"a": itemsA, "b": itemsB}},
			{"union", "{{ a | union(b) | length }}", map[string]any{"a": itemsA, "b": itemsB}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var before, after runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&before)
				start := time.Now()
				_, err := renderBounded(t, tc.tpl, tc.ctx)
				elapsed := time.Since(start)
				runtime.ReadMemStats(&after)
				allocMiB := float64(after.TotalAlloc-before.TotalAlloc) / (1024 * 1024)
				if err == nil || !strings.Contains(err.Error(), "budget exceeded") {
					t.Fatalf("%s shared-prefix 500x50k err = %v, want budget exceeded", tc.name, err)
				}
				if elapsed > budgetBailCeiling {
					t.Fatalf("%s shared-prefix 500x50k took %s, expected <%s", tc.name, elapsed, budgetBailCeiling)
				}
				if allocMiB > 32 {
					t.Fatalf("%s shared-prefix 500x50k allocated %.2f MiB, expected <32 MiB", tc.name, allocMiB)
				}
			})
		}
	})

	t.Run("mixed_string_slice_and_any_slice_equality_and_budget", func(t *testing.T) {
		ctx := map[string]any{
			"a": &List{[]any{[]string{"a", "b"}, []any{"a", "b"}, []string{"c"}}},
			"b": &List{[]any{[]any{"c"}, []string{"d"}}},
			"c": &List{[]any{[]any{"a", "b"}}},
		}
		out, err := renderBounded(t, "{{ a | unique | length }}", ctx)
		if err != nil || out != "2" {
			t.Fatalf("mixed unique = (%q, %v), want (\"2\", nil)", out, err)
		}
		out, err = renderBounded(t, "{{ a | difference(b) | length }}", ctx)
		if err != nil || out != "2" {
			t.Fatalf("mixed difference(b) = (%q, %v), want (\"2\", nil)", out, err)
		}
		out, err = renderBounded(t, "{{ a | difference(c) | length }}", ctx)
		if err != nil || out != "1" {
			t.Fatalf("mixed difference(c) = (%q, %v), want (\"1\", nil)", out, err)
		}
		out, err = renderBounded(t, "{{ a | union(b) | length }}", ctx)
		if err != nil || out != "3" {
			t.Fatalf("mixed union = (%q, %v), want (\"3\", nil)", out, err)
		}
		// Symmetry check: scalar string must never equal a sequence.
		if deepEq("[]", []string{}) || deepEq([]string{}, "[]") || deepEq("[]", []any{}) || deepEq([]any{}, "[]") {
			t.Fatal("scalar \"[]\" compared equal to empty slice")
		}

		// Large mixed []string vs []any with shared prefix must hit budget promptly.
		const nSlices = 100
		const sliceLen = 50_000
		mixed := make([]any, nSlices)
		for i := range nSlices {
			if i%2 == 0 {
				s := make([]string, sliceLen)
				for j := range sliceLen - 1 {
					s[j] = "same"
				}
				s[sliceLen-1] = fmt.Sprintf("m-%d", i)
				mixed[i] = s
			} else {
				s := make([]any, sliceLen)
				for j := range sliceLen - 1 {
					s[j] = "same"
				}
				s[sliceLen-1] = fmt.Sprintf("m-%d", i)
				mixed[i] = s
			}
		}
		start := time.Now()
		_, err = renderBounded(t, "{{ items | unique | length }}", map[string]any{"items": &List{mixed}})
		if err == nil || !strings.Contains(err.Error(), "budget exceeded") {
			t.Fatalf("mixed large unique err = %v, want budget exceeded", err)
		}
		if time.Since(start) > budgetBailCeiling {
			t.Fatalf("mixed large unique took >%s", budgetBailCeiling)
		}
	})

	t.Run("linear_seq_elems_independent_of_compare_budget", func(t *testing.T) {
		const chunkLen = 500_000
		ints := make([]any, chunkLen)
		for i := range ints {
			ints[i] = int64(i % 10)
		}
		strs := make([]any, chunkLen)
		for i := range strs {
			strs[i] = "x"
		}
		ctx := map[string]any{
			"ints": &List{ints},
			"strs": &List{strs},
			"maps": makeMaps(0, 2500),
		}

		// >1,000,000 linear fast-path elements (unique + difference + union = 2.5M)
		// followed by mixed-type [1, "a"] | unique must succeed.
		tpl := `{% set _ = ints | unique %}{% set _ = ints | difference(ints) %}{% set _ = strs | union(strs) %}{{ [1, "a"] | unique | length }}`
		out, err := renderBounded(t, tpl, ctx)
		if err != nil || out != "2" {
			t.Fatalf("linear >1M then mixed [1, \"a\"]|unique = (%q, %v), want (\"2\", nil)", out, err)
		}

		// maxRenderSeqElems (10M) remains enforced across fast-path calls.
		tplOverElems := `{% for _ in range(11) %}{% set _ = ints | union(ints) %}{% endfor %}`
		_, err = renderBounded(t, tplOverElems, ctx)
		if err == nil || !strings.Contains(err.Error(), "sequence element budget exceeded (10000000)") {
			t.Fatalf("11M fast-path elements err = %v, want sequence element budget exceeded (10000000)", err)
		}

		// maxSeqCompareOps (1M) remains enforced on slow-path deepEq calls.
		tplOverOps := `{% set _ = ints | unique %}{{ maps | unique | length }}`
		_, err = renderBounded(t, tplOverOps, ctx)
		if err == nil || !strings.Contains(err.Error(), "comparison budget exceeded (1000000 ops)") {
			t.Fatalf("slow-path >1M ops err = %v, want comparison budget exceeded (1000000 ops)", err)
		}
	})
}

// R4: []string set filters avoid []string -> []any intermediate boxing and
// plain-scalar select('in', ...) / reject('in', ...) / selectattr / rejectattr
// run in O(N+M) via hash sets while preserving exact semantics and budgets.
func TestR4StringSliceAndSelectInFastPaths(t *testing.T) {
	t.Run("string_slice_set_filters_no_intermediate_boxing", func(t *testing.T) {
		const n = 50_000
		strs := make([]string, n)
		for i := range strs {
			strs[i] = fmt.Sprintf("node-%05d", i)
		}
		excl := make([]string, n)
		copy(excl, strs)

		// difference(strs, strs) produces empty output; without []string -> []any
		// boxing, allocation stays tiny (< 4 MiB total across the render).
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		out, err := renderBounded(t, `{{ a | difference(b) | length }}`, map[string]any{"a": strs, "b": excl})
		runtime.ReadMemStats(&after)
		if err != nil || out != "0" {
			t.Fatalf("difference([]string, []string) = (%q, %v), want (\"0\", nil)", out, err)
		}
		allocMiB := float64(after.TotalAlloc-before.TotalAlloc) / (1024 * 1024)
		if allocMiB > 8 {
			t.Fatalf("difference([]string, []string) allocated %.2f MiB, expected < 8 MiB", allocMiB)
		}

		// unique / union / select('in') / reject('in') on []string inputs.
		ctx := map[string]any{
			"a":    []string{"a", "b", "a", "c"},
			"b":    []string{"b", "d"},
			"bigA": strs,
			"bigB": excl[:n/2],
		}
		out, err = renderBounded(t, `{{ a | unique | join(',') }}|{{ a | difference(b) | join(',') }}|{{ a | union(b) | join(',') }}|{{ bigA | select('in', bigB) | length }}|{{ bigA | reject('in', bigB) | length }}`, ctx)
		if err != nil || out != "a,b,c|a,a,c|a,b,c,d|25000|25000" {
			t.Fatalf("[]string set/select ops = (%q, %v)", out, err)
		}
	})

	t.Run("select_in_plain_scalar_fast_path_scale", func(t *testing.T) {
		const n = 50_000
		objs := make([]any, n)
		allowed := make([]string, n/2)
		for i := range n {
			name := fmt.Sprintf("node-%05d", i)
			objs[i] = map[string]any{"name": name}
			if i%2 == 0 {
				allowed[i/2] = name
			}
		}
		ctx := map[string]any{"objs": &List{objs}, "allowed": allowed}

		start := time.Now()
		out, err := renderBounded(t, `{{ range(50000) | select('in', range(50000)) | length }}|{{ range(50000) | reject('in', range(25000)) | length }}|{{ objs | selectattr('name', 'in', allowed) | length }}|{{ objs | rejectattr('name', 'in', allowed) | length }}`, ctx)
		if err != nil || out != "50000|25000|25000|25000" {
			t.Fatalf("50k select('in') fast path = (%q, %v), want (\"50000|25000|25000|25000\", nil)", out, err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("50k select('in') fast path took %s, expected < 2s", time.Since(start))
		}
	})

	t.Run("select_in_semantic_parity", func(t *testing.T) {
		ctx := map[string]any{
			"mixed":     &List{[]any{int64(1), "1", int64(2), "3", float64(1.0), true}},
			"strTarget": []string{"1", "2"},
			"intTarget": []any{int64(1), int64(3)},
			"strMap":    map[string]any{"a": int64(1)},
		}
		// 1 == '1', '2' == 2, and 1.0 == '1' match strTarget; '3' and true do not (bool never equals string).
		got, err := renderBounded(t, `{{ mixed | select('in', strTarget) | length }}|{{ mixed | reject('in', strTarget) | join(',') }}`, ctx)
		if err != nil || got != "4|3,True" {
			t.Fatalf("mixed vs strTarget = (%q, %v), want (\"4|3,True\", nil)", got, err)
		}
		// 1, '1', '3', 1.0, true match [1, 3]; 2 does not.
		got, err = renderBounded(t, `{{ mixed | select('in', intTarget) | length }}|{{ mixed | reject('in', intTarget) | join(',') }}`, ctx)
		if err != nil || got != "5|2" {
			t.Fatalf("mixed vs intTarget = (%q, %v), want (\"5|2\", nil)", got, err)
		}
		// Empty sequence, string substring, and mapping target cases.
		got, err = renderBounded(t, `{{ ['a','b'] | select('in', []) | length }}|{{ ['a','b'] | reject('in', []) | join(',') }}|{{ ['a','d','bc'] | select('in', 'abc') | join(',') }}|{{ ['a','b'] | select('in', strMap) | join(',') }}`, ctx)
		if err != nil || got != "0|a,b|a,bc|a" {
			t.Fatalf("edge targets = (%q, %v), want (\"0|a,b|a,bc|a\", nil)", got, err)
		}
	})

	t.Run("select_in_seq_elems_budget_enforced", func(t *testing.T) {
		big := make([]string, 50_000)
		for i := range big {
			big[i] = "x"
		}
		// 101 * (50k + 50k) = 10.1M > 10M seqElems budget.
		_, err := renderBounded(t, `{% for _ in range(101) %}{% set _ = big | select('in', big) %}{% endfor %}`, map[string]any{"big": big})
		if err == nil || !strings.Contains(err.Error(), "sequence element budget exceeded (10000000)") {
			t.Fatalf("select('in') > 10M seqElems err = %v, want sequence element budget exceeded (10000000)", err)
		}
	})
}

func TestSeqAllInt64sEmptyStringSlice(t *testing.T) {
	emptyStr := seqView{kind: seqStr, strVal: []string{}}
	if seqAllInt64s(emptyStr) {
		t.Fatal("seqAllInt64s(empty seqStr) = true, want false")
	}
	if !seqAllStrings(emptyStr) {
		t.Fatal("seqAllStrings(empty seqStr) = false, want true")
	}
	nonEmptyStr := seqView{kind: seqStr, strVal: []string{"a"}}
	if seqAllInt64s(nonEmptyStr) {
		t.Fatal("seqAllInt64s(non-empty seqStr) = true, want false")
	}

	got, err := renderBounded(t, `{{ a | union(b) | to_json }}|{{ a | union(c) | to_json }}`, map[string]any{
		"a": []string{},
		"b": []string{},
		"c": []any{int64(1), int64(2)},
	})
	if err != nil {
		t.Fatalf("union on empty []string{} failed: %v", err)
	}
	if got != "[]|[1,2]" {
		t.Fatalf("union on empty []string{} = %q, want %q", got, "[]|[1,2]")
	}
}

func TestAllPlainIntNormalizedAndForUnpackLoopVars(t *testing.T) {
	// Plain Go int values inside []any must hit the O(N) int64 fast path without
	// panicking, while mixed int+float64 still falls back to deepEq (1 == 1.0).
	svInts := seqView{kind: seqAny, anyVal: []any{1, int64(2), 1}}
	if !seqAllInt64s(svInts) {
		t.Fatal("seqAllInt64s([]any{1, int64(2), 1}) = false, want true")
	}
	if seqAllInt64s(seqView{kind: seqAny, anyVal: []any{1, 1.0}}) {
		t.Fatal("seqAllInt64s([]any{1, 1.0}) = true, want false")
	}
	got, err := renderBounded(t,
		`{{ a | unique | to_json }}|{{ a | difference(b) | to_json }}|{{ a | union(b) | to_json }}|{{ a | select('in', b) | to_json }}|{{ a | reject('in', b) | to_json }}`,
		map[string]any{
			"a": []any{1, 2, 1, int64(3)},
			"b": []any{2, int64(4)},
		},
	)
	if err != nil {
		t.Fatalf("int seq filters failed: %v", err)
	}
	if want := "[1,2,3]|[1,1,3]|[1,2,3,4]|[2]|[1,1,3]"; got != want {
		t.Fatalf("int seq filters = %q, want %q", got, want)
	}

	// Unpack loop without `if` condition skips pre-pass while preserving loop.* semantics;
	// unpack loop with `if` condition runs pre-pass so loop.length/last/revindex reflect filtered items.
	loopOut, err := renderBounded(t,
		`{% for k, v in pairs %}{{ k }}={{ v }}({{ loop.index }}/{{ loop.length }}:{{ loop.revindex }}:{{ loop.last }});{% endfor %}|{% for k, v in pairs if v > 1 %}{{ k }}={{ v }}({{ loop.index }}/{{ loop.length }}:{{ loop.revindex }}:{{ loop.last }});{% endfor %}`,
		map[string]any{
			"pairs": []any{[]any{"a", 1}, []any{"b", 2}, []any{"c", 3}},
		},
	)
	if err != nil {
		t.Fatalf("for unpack loop failed: %v", err)
	}
	wantLoop := "a=1(1/3:3:False);b=2(2/3:2:False);c=3(3/3:1:True);|b=2(1/2:2:False);c=3(2/2:1:True);"
	if loopOut != wantLoop {
		t.Fatalf("for unpack loop = %q, want %q", loopOut, wantLoop)
	}

	// Verify |sort neither mutates its input nor breaks stability after removing extra copy.
	orig := []any{map[string]any{"k": 2, "id": "a"}, map[string]any{"k": 1, "id": "b"}, map[string]any{"k": 2, "id": "c"}}
	sortOut, err := renderBounded(t, `{{ items | sort(attribute='k') | map(attribute='id') | join(',') }}`, map[string]any{"items": orig})
	if err != nil {
		t.Fatalf("sort failed: %v", err)
	}
	if sortOut != "b,a,c" {
		t.Fatalf("sort = %q, want b,a,c", sortOut)
	}
	if orig[0].(map[string]any)["id"] != "a" || orig[1].(map[string]any)["id"] != "b" {
		t.Fatalf("sort mutated caller slice: %+v", orig)
	}
}
