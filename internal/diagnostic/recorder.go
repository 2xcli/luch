package diagnostic

import (
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	QueueSize        = 256
	repeatLimit      = 64
	repeatWindow     = 30 * time.Second
	maxFieldPairs    = 32
	maxFieldBytes    = 256
	lifecycleReserve = 32
)

// Recorder decouples runtime producers from one potentially stalled disk
// writer. Memory and goroutine counts are fixed; overload drops observations.
type Recorder struct {
	queue   chan Event
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once
	closed  atomic.Bool
	dropped atomic.Uint64
	write   func(Event) error
}

func NewRecorder(write func(Event) error) *Recorder {
	r := &Recorder{queue: make(chan Event, QueueSize), stop: make(chan struct{}), done: make(chan struct{}), write: write}
	go r.run()
	return r
}

func (r *Recorder) Emit(event Event) {
	if r.closed.Load() {
		return
	}
	// Leave capacity for operation/exit observations during a warning flood.
	if event.Repeat && len(r.queue) >= QueueSize-lifecycleReserve {
		r.dropped.Add(1)
		return
	}
	if event.Time.IsZero() {
		event.Time = time.Now()
	}
	event.Name = bounded(event.Name, 64)
	length := min(len(event.Fields)/2, maxFieldPairs) * 2
	fields := make([]string, length)
	for index := range fields {
		fields[index] = bounded(event.Fields[index], maxFieldBytes)
	}
	event.Fields = fields
	select {
	case r.queue <- event:
	default:
		r.dropped.Add(1)
	}
}

func bounded(value string, size int) string {
	if len(value) > size {
		return strings.ToValidUTF8(value[:size], "")
	}
	return value
}

// Close makes a best effort to drain, without waiting indefinitely for storage.
func (r *Recorder) Close(budget time.Duration) {
	r.once.Do(func() { r.closed.Store(true); close(r.stop) })
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case <-r.done:
	case <-timer.C:
	}
}

type repetition struct {
	first Event
	last  time.Time
	count uint64
}

func repeatKey(event Event) string {
	var key strings.Builder
	key.WriteString(strconv.Quote(event.Name))
	for index := 0; index+1 < len(event.Fields); index += 2 {
		if event.Fields[index] == "elapsed_ms" {
			continue
		}
		key.WriteString(strconv.Quote(event.Fields[index]))
		key.WriteString(strconv.Quote(event.Fields[index+1]))
	}
	return key.String()
}

func (r *Recorder) run() {
	defer close(r.done)
	ticker := time.NewTicker(repeatWindow)
	defer ticker.Stop()
	repeats := make(map[string]*repetition)
	var failures uint64
	write := func(event Event) bool {
		if err := r.write(event); err != nil {
			failures++
			return false
		}
		return true
	}
	loss := func() {
		dropped := r.dropped.Load()
		if dropped == 0 && failures == 0 {
			return
		}
		if write(Event{Time: time.Now(), Name: "diagnostic_loss", Fields: []string{
			"result", "warning", "dropped_events", strconv.FormatUint(dropped, 10), "write_failures", strconv.FormatUint(failures, 10),
		}}) {
			if dropped > 0 {
				r.dropped.Add(^dropped + 1) // subtract only the reported snapshot
			}
			failures = 0
		}
	}
	flushRepeat := func(repeat *repetition) {
		if repeat.count == 0 {
			return
		}
		fields := append(append([]string(nil), repeat.first.Fields...),
			"original_event", repeat.first.Name, "suppressed_count", strconv.FormatUint(repeat.count, 10),
			"first_at", repeat.first.Time.UTC().Format(time.RFC3339Nano), "last_at", repeat.last.UTC().Format(time.RFC3339Nano))
		write(Event{Time: time.Now(), Name: "diagnostic_repeated", Fields: fields})
	}
	flush := func() {
		for key, repeat := range repeats {
			flushRepeat(repeat)
			delete(repeats, key)
		}
		loss()
	}
	consume := func(event Event) {
		if !event.Repeat {
			write(event)
			return
		}
		key := repeatKey(event)
		if repeat := repeats[key]; repeat != nil {
			repeat.count++
			repeat.last = event.Time
			return
		}
		if len(repeats) == repeatLimit {
			// Evict one bounded entry instead of growing for arbitrary signatures.
			for oldKey, repeat := range repeats {
				flushRepeat(repeat)
				delete(repeats, oldKey)
				break
			}
		}
		if write(event) {
			repeats[key] = &repetition{first: event, last: event.Time}
		}
	}
	for {
		select {
		case event := <-r.queue:
			consume(event)
		case <-ticker.C:
			flush()
		case <-r.stop:
			for {
				select {
				case event := <-r.queue:
					consume(event)
				default:
					flush()
					return
				}
			}
		}
	}
}
