package ledger

import "time"

// DefaultMaxEntries is the default entry ceiling applied lazily to
// zero-value ledgers and KeyedMemo instances to prevent unbounded
// growth under high key churn. Call SetMaxEntries(n) to override
// (n < 0 disables the ceiling; n == 0 restores DefaultMaxEntries).
const DefaultMaxEntries = 10_000

func normalizeMaxEntries(n int) int {
	if n < 0 {
		return -1
	}
	return n
}

func resolveMaxEntries(configured int) int {
	if configured == 0 {
		return DefaultMaxEntries
	}
	if configured < 0 {
		return -1
	}
	return configured
}

type fifoSlot[K comparable] struct {
	key  K
	live bool
}

// fifoOrder tracks insertion order for O(1) amortized oldest-key eviction and
// O(1) delete using a slice-backed ring buffer and index map, avoiding per-node
// container/list heap allocations.
type fifoOrder[K comparable] struct {
	ring  []fifoSlot[K]
	head  int
	tail  int
	used  int
	count int
	pos   map[K]int
}

func (f *fifoOrder[K]) repack(newCap int) {
	next := make([]fifoSlot[K], newCap)
	if f.pos == nil {
		f.pos = make(map[K]int, f.count)
	}
	j := 0
	for i := range f.used {
		idx := (f.head + i) % len(f.ring)
		slot := f.ring[idx]
		if !slot.live {
			continue
		}
		next[j] = slot
		f.pos[slot.key] = j
		j++
	}
	f.ring = next
	f.head = 0
	f.tail = j
	f.used = j
}

func (f *fifoOrder[K]) advanceHead() {
	for f.used > 0 && !f.ring[f.head].live {
		f.head = (f.head + 1) % len(f.ring)
		f.used--
	}
}

func (f *fifoOrder[K]) push(key K) {
	if f.pos != nil {
		if _, ok := f.pos[key]; ok {
			return
		}
	}
	if f.used == len(f.ring) {
		if len(f.ring) > 0 && f.count*2 <= len(f.ring) {
			f.repack(len(f.ring))
		} else {
			f.repack(max(8, len(f.ring)*2))
		}
	}
	if f.pos == nil {
		f.pos = make(map[K]int, 8)
	}
	f.ring[f.tail] = fifoSlot[K]{key: key, live: true}
	f.pos[key] = f.tail
	f.tail = (f.tail + 1) % len(f.ring)
	f.used++
	f.count++
}

func (f *fifoOrder[K]) remove(key K) {
	if f.pos == nil {
		return
	}
	idx, ok := f.pos[key]
	if !ok {
		return
	}
	delete(f.pos, key)
	f.ring[idx] = fifoSlot[K]{}
	f.count--
	if f.count == 0 {
		f.clear()
		return
	}
	if idx == f.head {
		f.advanceHead()
	}
	if len(f.ring) > 16 && f.count <= len(f.ring)/4 {
		f.repack(max(8, f.count*2))
	}
}

func (f *fifoOrder[K]) popOldest() (K, bool) {
	if f.count == 0 {
		var zero K
		return zero, false
	}
	f.advanceHead()
	key := f.ring[f.head].key
	f.ring[f.head] = fifoSlot[K]{}
	delete(f.pos, key)
	f.count--
	if f.count == 0 {
		f.clear()
		return key, true
	}
	f.advanceHead()
	if len(f.ring) > 16 && f.count <= len(f.ring)/4 {
		f.repack(max(8, f.count*2))
	}
	return key, true
}

func (f *fifoOrder[K]) clear() {
	f.ring = nil
	f.head = 0
	f.tail = 0
	f.used = 0
	f.count = 0
	f.pos = nil
}

type timeNode struct {
	key string
	at  time.Time
}

// timeIndex maintains a min-heap over (at, key) with O(1) index lookup
// so bounded timestamped ledgers evict the oldest timestamp in O(log N).
type timeIndex struct {
	nodes []timeNode
	pos   map[string]int
}

func (h *timeIndex) less(i, j int) bool {
	if h.nodes[i].at.Equal(h.nodes[j].at) {
		return h.nodes[i].key < h.nodes[j].key
	}
	return h.nodes[i].at.Before(h.nodes[j].at)
}

func (h *timeIndex) swap(i, j int) {
	h.nodes[i], h.nodes[j] = h.nodes[j], h.nodes[i]
	h.pos[h.nodes[i].key] = i
	h.pos[h.nodes[j].key] = j
}

func (h *timeIndex) siftUp(i int) {
	for i > 0 {
		p := (i - 1) / 2
		if !h.less(i, p) {
			break
		}
		h.swap(i, p)
		i = p
	}
}

func (h *timeIndex) siftDown(i int) {
	n := len(h.nodes)
	for {
		l := 2*i + 1
		if l >= n {
			break
		}
		best := l
		if r := l + 1; r < n && h.less(r, l) {
			best = r
		}
		if !h.less(best, i) {
			break
		}
		h.swap(i, best)
		i = best
	}
}

func (h *timeIndex) upsert(key string, at time.Time) {
	// Strip monotonic clock reading so mixed monotonic (e.g. time.Now())
	// and wall-clock-only (e.g. Seed) timestamps maintain a strict weak
	// order across NTP wall-clock steps.
	at = at.Round(0)
	if h.pos == nil {
		h.pos = map[string]int{}
	}
	if i, ok := h.pos[key]; ok {
		old := h.nodes[i].at
		h.nodes[i].at = at
		if at.Before(old) {
			h.siftUp(i)
		} else {
			h.siftDown(i)
		}
		return
	}
	i := len(h.nodes)
	h.nodes = append(h.nodes, timeNode{key: key, at: at})
	h.pos[key] = i
	h.siftUp(i)
}

func (h *timeIndex) remove(key string) {
	if h.pos == nil {
		return
	}
	i, ok := h.pos[key]
	if !ok {
		return
	}
	h.removeAt(i)
}

func (h *timeIndex) removeAt(i int) {
	last := len(h.nodes) - 1
	key := h.nodes[i].key
	delete(h.pos, key)
	if i != last {
		h.nodes[i] = h.nodes[last]
		h.pos[h.nodes[i].key] = i
	}
	h.nodes[last] = timeNode{}
	h.nodes = h.nodes[:last]
	if len(h.nodes) == 0 {
		h.nodes = nil
		h.pos = nil
		return
	}
	if i < len(h.nodes) {
		h.siftUp(i)
		h.siftDown(i)
	}
}

func (h *timeIndex) peekOldest() (string, time.Time, bool) {
	if len(h.nodes) == 0 {
		return "", time.Time{}, false
	}
	return h.nodes[0].key, h.nodes[0].at, true
}

func (h *timeIndex) popOldest() (string, time.Time, bool) {
	if len(h.nodes) == 0 {
		return "", time.Time{}, false
	}
	n := h.nodes[0]
	h.removeAt(0)
	return n.key, n.at, true
}

func (h *timeIndex) clear() {
	h.nodes = nil
	h.pos = nil
}
