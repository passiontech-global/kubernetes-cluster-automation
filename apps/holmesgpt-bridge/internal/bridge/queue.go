// queue.go — 2-tier bounded priority dispatch queue for holmesgpt-bridge.
package bridge

import (
	"strings"
	"sync"
)

const (
	priorityNormal = 0
	priorityHigh   = 1
)

// priorityQueue is a bounded 2-tier FIFO dispatch queue where high-priority
// jobs (P0, critical severity, control-plane, selfheal escalations) preempt
// normal/workload jobs. When maxSize >= 2, highReserve slots are reserved
// strictly for the high-priority lane so noisy normal-priority workload storms
// cannot starve P0/critical/selfheal escalations.
type priorityQueue struct {
	mu          sync.Mutex
	maxSize     int
	highReserve int
	normalMax   int
	high        []Job
	normal      []Job
	notify      chan struct{}
}

func newPriorityQueue(maxSize int) *priorityQueue {
	if maxSize <= 0 {
		maxSize = 100
	}
	highReserve := 0
	if maxSize >= 2 {
		highReserve = max(1, maxSize/4)
	}
	return &priorityQueue{
		maxSize:     maxSize,
		highReserve: highReserve,
		normalMax:   maxSize - highReserve,
		notify:      make(chan struct{}, 1),
	}
}

func effectiveJobPriority(job Job) int {
	if job.Priority >= priorityHigh {
		return priorityHigh
	}
	if strings.EqualFold(strings.TrimSpace(job.Source), "selfheal") {
		return priorityHigh
	}
	sev := strings.ToLower(strings.TrimSpace(job.Severity))
	if sev == "critical" || sev == "p0" {
		return priorityHigh
	}
	return priorityNormal
}

func (q *priorityQueue) TryPush(job Job) bool {
	prio := effectiveJobPriority(job)
	job.Priority = prio

	q.mu.Lock()
	if len(q.high)+len(q.normal) >= q.maxSize {
		q.mu.Unlock()
		return false
	}
	if prio < priorityHigh && q.normalMax > 0 && len(q.normal) >= q.normalMax {
		q.mu.Unlock()
		return false
	}
	if prio >= priorityHigh {
		q.high = append(q.high, job)
	} else {
		q.normal = append(q.normal, job)
	}
	q.mu.Unlock()

	select {
	case q.notify <- struct{}{}:
	default:
	}
	return true
}

func (q *priorityQueue) LaneDepths() (high, normal, storm int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	high = len(q.high)
	normal = len(q.normal)
	for _, j := range q.high {
		if j.StormDigest != "" {
			storm++
		}
	}
	for _, j := range q.normal {
		if j.StormDigest != "" {
			storm++
		}
	}
	return high, normal, storm
}

// ForcePushHigh enqueues a job into the high-priority tier without checking
// maxSize, used during graceful shutdown when draining a flushed storm digest.
func (q *priorityQueue) ForcePushHigh(job Job) {
	job.Priority = priorityHigh
	q.mu.Lock()
	q.high = append(q.high, job)
	q.mu.Unlock()

	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func popQueueHead(s *[]Job) (Job, bool) {
	q := *s
	if len(q) == 0 {
		return Job{}, false
	}
	job := q[0]
	copy(q, q[1:])
	q[len(q)-1] = Job{}
	*s = q[:len(q)-1]
	return job, true
}

func (q *priorityQueue) TryPop() (Job, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if job, ok := popQueueHead(&q.high); ok {
		return job, true
	}
	return popQueueHead(&q.normal)
}

func (q *priorityQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.high) + len(q.normal)
}

func (q *priorityQueue) Notify() <-chan struct{} {
	return q.notify
}

func (b *Bridge) enqueueJob(job Job) bool {
	ok := b.queue.TryPush(job)
	if !ok {
		b.incDropped(effectiveJobPriority(job))
	}
	return ok
}

func (b *Bridge) incDropped(prio int) {
	if prio >= priorityHigh {
		b.droppedTotal[priorityHigh].Add(1)
	} else {
		b.droppedTotal[priorityNormal].Add(1)
	}
}

func (b *Bridge) tryDequeueJob() (Job, bool) {
	return b.queue.TryPop()
}

func (b *Bridge) queueDepth() int {
	return b.queue.Len()
}
