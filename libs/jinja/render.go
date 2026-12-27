package jinja

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

type renderBudget struct {
	loopSteps    int // render-scoped cumulative {% for %} step counter
	seqOps       int // render-scoped cumulative sequence-filter compare budget
	seqElems     int // render-scoped cumulative sequence-filter linear element budget
	flattenSteps int // render-scoped cumulative |flatten walk step counter
	sortSteps    int // render-scoped cumulative |sort and |min/|max key-walk step counter
}

func (b *renderBudget) loopStepsPtr() *int {
	if b == nil {
		return new(int)
	}
	return &b.loopSteps
}

func (b *renderBudget) seqOpsPtr() *int {
	if b == nil {
		return nil
	}
	return &b.seqOps
}

func (b *renderBudget) seqElemsPtr() *int {
	if b == nil {
		return nil
	}
	return &b.seqElems
}

func (b *renderBudget) flattenStepsPtr() *int {
	if b == nil {
		return nil
	}
	return &b.flattenSteps
}

func (b *renderBudget) sortStepsPtr() *int {
	if b == nil {
		return new(int)
	}
	return &b.sortSteps
}

type scope struct {
	vars   map[string]any
	parent *scope
	env    *Env
	lookup func(name string) any // external var resolver (checked after local scope chain)
	budget *renderBudget
}

func (s *scope) getBudget() *renderBudget {
	if s == nil {
		return nil
	}
	return s.budget
}

func burnLoopStep(steps *int) error {
	*steps++
	if *steps > maxLoopSteps {
		return fmt.Errorf("for: loop iterations exceed %d", maxLoopSteps)
	}
	return nil
}

func burnLoopSteps(steps *int, count int) error {
	if count <= 0 {
		return nil
	}
	if count > maxLoopSteps-*steps {
		*steps = maxLoopSteps + 1
		return fmt.Errorf("for: loop iterations exceed %d", maxLoopSteps)
	}
	*steps += count
	return nil
}

// builtinLookup/builtinRange are the two name-bound builtins
// scope.get returns. They are package-level (not per-call closures)
// because neither captures render state — the scope arrives as the
// call's third argument — so a template calling lookup()/range()
// repeatedly doesn't allocate a fresh func value per scope.get.
var builtinLookup = builtinFunc(func(args []any, kw map[string]any, sc *scope) (any, error) {
	return doLookup(args, sc)
})

var builtinRange = builtinFunc(func(args []any, kw map[string]any, _ *scope) (any, error) {
	var lo, hi, step int64 = 0, 0, 1
	if len(args) == 1 {
		hi, _ = ToInt(args[0])
	} else if len(args) >= 2 {
		lo, _ = ToInt(args[0])
		hi, _ = ToInt(args[1])
	}
	if len(args) > 2 {
		step, _ = ToInt(args[2])
	}
	if step == 0 {
		// lo<hi with step 0 never advances — unbounded
		// append = hang+OOM. Python raises ValueError.
		return nil, errors.New("range: step cannot be zero")
	}
	// Compute the length arithmetically BEFORE looping —
	// a `for i += step` condition check can't see step
	// wrap the counter (range(-1,-2,MinInt64): -1 wraps to
	// MaxInt64 which still satisfies i>hi → unbounded
	// append). hi-lo itself overflows int64 at the
	// extremes, so count in unsigned space where the
	// difference is exact.
	var count uint64
	if step > 0 && hi > lo {
		d, u := uint64(hi)-uint64(lo), uint64(step)
		count = d / u
		if d%u != 0 {
			count++
		}
	} else if step < 0 && lo > hi {
		// -uint64(step) is |step| even for MinInt64,
		// where -step can't exist as an int64.
		d, u := uint64(lo)-uint64(hi), -uint64(step)
		count = d / u
		if d%u != 0 {
			count++
		}
	}
	if count > rangeMaxOut {
		return nil, fmt.Errorf("range: %d elements exceeds cap %d", count, rangeMaxOut)
	}
	// Arithmetic range representation: callers iterating, filtering,
	// or indexing range() get zero-alloc O(1) elements until explicitly
	// materialized (e.g. | list).
	return intRange{lo: lo, step: step, count: int(count)}, nil
})

func (s *scope) get(name string) any {
	var root *scope
	for cur := s; cur != nil; cur = cur.parent {
		if v, ok := cur.vars[name]; ok {
			return v
		}
		root = cur
	}
	if root != nil && root.lookup != nil {
		v := root.lookup(name)
		if _, u := v.(Undefined); !u {
			if v != nil || (name != "lookup" && name != "ansible.builtin.lookup" && name != "range") {
				return v
			}
		}
	}
	switch name {
	case "lookup", "ansible.builtin.lookup":
		return builtinLookup
	case "range":
		return builtinRange
	}
	return Undefined{name}
}

// ---------------- template nodes ----------------

type tnode interface {
	render(s *scope, b *strings.Builder) error
}

type textNode string

func (t textNode) render(_ *scope, b *strings.Builder) error {
	if b.Len() > maxStringBytes || len(t) > maxStringBytes-b.Len() {
		return fmt.Errorf("render: output exceeds %d bytes", maxStringBytes)
	}
	b.WriteString(string(t))
	return nil
}

type exprNode struct{ e expr }

func (n exprNode) render(s *scope, b *strings.Builder) error {
	v, err := n.e.eval(s)
	if err != nil {
		return err
	}
	// writeStringify streams straight into the output builder —
	// Stringify(v) would allocate an intermediate string only to
	// copy it here.
	writeStringify(v, b)
	return nil
}

type setNode struct {
	name string
	e    expr
}

func (n setNode) render(s *scope, _ *strings.Builder) error {
	v, err := n.e.eval(s)
	if err != nil {
		return err
	}
	if s.vars == nil {
		s.vars = make(map[string]any)
	}
	s.vars[n.name] = v
	return nil
}

type forNode struct {
	names    []string
	list     expr
	conds    []expr // {% for x in seq if cond [if cond2] %} filters
	body     []tnode
	usesLoop bool
}

// bind assigns the loop variable(s) for one item. Unpacking N
// names requires the item to yield exactly N values — python
// raises "cannot unpack"/"too many values to unpack" where the
// loose match used to bind literal "key"/"value" strings off
// dict2items pairs, char-split keys, or silently drop extras.
func (n forNode) bind(s *scope, it any) error {
	if len(n.names) == 1 {
		s.vars[n.names[0]] = it
		return nil
	}
	// A mapping is not a pair — iterating it yields keys, and a
	// 2-key mapping would "unpack" into its own key names. The
	// idiom is x.key/x.value on a single loop var, or .items()
	// which yields real [k,v] pairs.
	if isMappingValue(it) {
		return fmt.Errorf("for: cannot unpack a mapping into %d names — use .items() or a single loop var", len(n.names))
	}
	pair, err := toIterBounded(it, maxSeqElems)
	if err != nil {
		return fmt.Errorf("for: %w", err)
	}
	if len(pair) != len(n.names) {
		return fmt.Errorf("for: cannot unpack item with %d values into %d names", len(pair), len(n.names))
	}
	for i, nm := range n.names {
		s.vars[nm] = pair[i]
	}
	return nil
}

func (n forNode) render(s *scope, b *strings.Builder) error {
	v, err := n.list.eval(s)
	if err != nil {
		return err
	}
	// Iterating a mapping yields its KEYS as plain strings — a
	// `for k,v in omap` then char-splits each key (or binds garbage
	// where python raises "cannot unpack"). Fail loud for ANY unpack
	// arity > 1: the idiom is `.items()`/`dict2items`, which yields
	// real pairs. (== 2 used to be the only rejected arity; >= 3
	// fell through to a confusing per-item unpack error.)
	if isMappingValue(v) && len(n.names) > 1 {
		if len(n.names) != 2 {
			return fmt.Errorf("for: cannot unpack a mapping into %d names — use .items() or a single loop var", len(n.names))
		}
		return errors.New("for: cannot unpack mapping keys — use .items() or dict2items")
	}
	// Jinja scopes a for body: the loop var(s) and any {% set %}
	// inside do NOT leak past {% endfor %}. Run the loop in a child
	// scope linked via parent — shared *List/*OMap values still mutate
	// through (append-in-loop keeps working), only rebindings are
	// block-local, without cloning the outer map.
	var seq seqView
	if sv, ok := asSeq(v); ok {
		if sv.len() > maxSeqElems {
			return fmt.Errorf("for: sequence exceeds max %d elements", maxSeqElems)
		}
		seq = sv
	} else {
		items, err := toIterBounded(v, maxSeqElems)
		if err != nil {
			return fmt.Errorf("for: %w", err)
		}
		seq = seqView{kind: seqAny, anyVal: items}
	}
	ln := seq.len()
	if ln == 0 {
		return nil
	}
	steps := s.getBudget().loopStepsPtr()
	if len(n.conds) == 0 && len(n.body) == 0 && len(n.names) == 1 {
		return burnLoopSteps(steps, ln)
	}
	inner := &scope{
		vars:   make(map[string]any, len(n.names)+2),
		parent: s,
		env:    s.env,
		budget: s.budget,
	}
	// Only clone *List/[]any whose backing slice is live; *OMap/map/
	// []string/string/intRange already cannot mutate through a body
	// call like l.pop(0). Clone before the `if` filter pass too so an
	// inline mutation inside a condition cannot shift the backing array
	// mid-pass.
	if seq.isLiveAlias() {
		seq.anyVal = slices.Clone(seq.anyVal)
	}
	if len(n.conds) > 0 {
		var kept []any
		for i := range ln {
			if err := burnLoopStep(steps); err != nil {
				return err
			}
			it := seq.at(i)
			if err := n.bind(inner, it); err != nil {
				return err
			}
			ok := true
			for _, ce := range n.conds {
				cv, err := ce.eval(inner)
				if err != nil {
					return err
				}
				if !Truthy(cv) {
					ok = false
					break
				}
			}
			if ok {
				kept = append(kept, it)
			}
		}
		if len(kept) == 0 {
			return nil
		}
		seq = seqView{kind: seqAny, anyVal: kept}
		ln = len(kept)
		if len(n.body) == 0 {
			return burnLoopSteps(steps, ln)
		}
	}
	// One loop OMap is allocated per for-render (and skipped entirely
	// when the body never references `loop`) and its seven keys are
	// re-Set (overwrite-in-place, insertion order preserved) per
	// iteration — a fresh OMap per iteration allocated identical
	// content every round. Note: capturing `loop` itself in a list
	// across iterations aliases this single mutated OMap (all entries
	// reflect the final iteration). The inner.vars["loop"] assignment
	// must STAY inside the loop: a {% set loop = x %} inside the body
	// writes this map slot, and the next iteration must re-install the
	// shared loop OMap. NewOMapCap(7): the seven loop.* keys are
	// known up front — no grow-realloc on first Set.
	var loop *OMap
	if n.usesLoop {
		loop = NewOMapCap(7)
	}
	singleName := ""
	if len(n.names) == 1 {
		singleName = n.names[0]
	}
	for i := range ln {
		if err := burnLoopStep(steps); err != nil {
			return err
		}
		it := seq.at(i)
		if singleName != "" {
			inner.vars[singleName] = it
		} else if err := n.bind(inner, it); err != nil {
			return err
		}
		if loop != nil {
			loop.Set("index", int64(i+1))
			loop.Set("index0", int64(i))
			loop.Set("revindex", int64(ln-i))
			loop.Set("revindex0", int64(ln-i-1))
			loop.Set("first", i == 0)
			loop.Set("last", i == ln-1)
			loop.Set("length", int64(ln))
			inner.vars["loop"] = loop
		}
		if err := renderNodes(n.body, inner, b); err != nil {
			return err
		}
	}
	return nil
}

type ifArm struct {
	cond expr // nil = else
	body []tnode
}

type ifNode struct{ arms []ifArm }

func (n ifNode) render(s *scope, b *strings.Builder) error {
	for _, arm := range n.arms {
		if arm.cond == nil {
			return renderNodes(arm.body, s, b)
		}
		v, err := arm.cond.eval(s)
		if err != nil {
			return err
		}
		if Truthy(v) {
			return renderNodes(arm.body, s, b)
		}
	}
	return nil
}

func renderNodes(nodes []tnode, s *scope, b *strings.Builder) error {
	for _, n := range nodes {
		if err := n.render(s, b); err != nil {
			return err
		}
		// Per-node check bounds the Render buffer: a {% for %}
		// writing maxStringBytes+ per iteration is an OOM, not a
		// render — overshoot is capped at one node's output.
		if b.Len() > maxStringBytes {
			return fmt.Errorf("render: output exceeds %d bytes", maxStringBytes)
		}
	}
	return nil
}
