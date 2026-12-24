// Command timing looks for running time that depends on a secret, in the way of
// dudect (Reparaz, Balasch and Verbauwhede, "Dude, is my code constant time?",
// 2017): it times one operation on inputs of two classes, taken in random
// order, and compares the two sets of times with Welch's t-test. Run it from
// the bench directory, on a quiet machine:
//
//	go run ./timing                       # every target, two minutes each
//	go run ./timing -run '^mlkem' -time 10m
//	go run ./timing -dry                  # run every input once, time nothing
//
// Two controls run first whatever -run says: a comparison that stops at the
// first difference, which must be reported, and one that does not, which must
// not. A result of "ok" means no difference was seen with this many samples on
// this machine, not that there is none.
package main

import (
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
)

// outcome is what an operation is expected to do with an input.
type outcome int

const (
	succeeds outcome = iota
	fails
	either
)

// sample is one input. load prepares it outside the timed region, typically by
// copying it to a buffer that every sample shares, so that where an input lies
// in memory says nothing about its class. run is the timed operation.
type sample struct {
	load func()
	run  func() error
}

// target is one operation and its two classes of input.
type target struct {
	name, classes string
	// pool is the number of distinct inputs of each class, 64 if zero.
	pool int
	want outcome
	// build returns a generator, called for class 0 and class 1 in turn.
	build func() func(class int) sample
}

func main() {
	pattern := flag.String("run", ".", "regular expression choosing the targets")
	budget := flag.Duration("time", 2*time.Minute, "time to measure each target")
	limit := flag.Int("samples", 1_000_000, "most measurements to take of each target")
	dry := flag.Bool("dry", false, "run every input once and time nothing")
	flag.Parse()
	chosen, err := regexp.Compile(*pattern)
	if err != nil {
		fmt.Fprintln(os.Stderr, "timing:", err)
		os.Exit(2)
	}
	all := controls()
	for _, t := range targets() {
		if chosen.MatchString(t.name) {
			all = append(all, t)
		}
	}

	// One thread, and collections only between batches of measurements.
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	debug.SetGCPercent(-1)

	if !*dry {
		fmt.Printf("%s %s/%s, %d CPUs, load %s, %v or %d measurements per target\n",
			runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), load(), *budget, *limit)
	}
	failed := false
	for i, t := range all {
		pools := fill(t)
		if *dry {
			if err := once(t, pools); err != nil {
				fmt.Printf("%-44s %v\n", t.name, err)
				failed = true
			} else {
				fmt.Printf("%-44s inputs run\n", t.name)
			}
			runtime.GC()
			continue
		}
		r := judge(measure(pools, *budget, *limit))
		fmt.Printf("%-44s %-7s |t|=%-8.2f %-13s n=%d+%d mean difference %.1f ns (%s)\n",
			t.name, r.verdict(), r.t, r.test, r.n[0], r.n[1], r.difference, t.classes)
		// The first target must be reported and the second must not.
		switch {
		case i == 0 && r.verdict() != "LEAK":
			fmt.Println("timing: the leaky control was not reported; nothing below would mean anything")
			os.Exit(1)
		case i == 1 && r.verdict() != "ok":
			fmt.Println("timing: the constant-time control was reported; this machine or setup is too noisy")
			os.Exit(1)
		case i > 1 && r.verdict() == "LEAK":
			failed = true
		}
	}
	if !*dry {
		fmt.Printf("load %s\n", load())
	}
	if failed {
		os.Exit(1)
	}
}

// fill builds the inputs, taking the classes in turn so that neither is laid out
// apart from the other.
func fill(t target) (pools [2][]sample) {
	size := t.pool
	if size == 0 {
		size = 64
	}
	inputs = nil
	next := t.build()
	for range size {
		for class := range pools {
			pools[class] = append(pools[class], next(class))
		}
	}
	return pools
}

// once runs every input and checks that it does what the target says.
func once(t target, pools [2][]sample) error {
	for class, pool := range pools {
		for i, s := range pool {
			if s.load != nil {
				s.load()
			}
			err := s.run()
			if t.want == succeeds && err != nil || t.want == fails && err == nil {
				return fmt.Errorf("class %d input %d: unexpected result: %v", class, i, err)
			}
		}
	}
	return nil
}

// sink keeps results alive, so that no operation is optimised away.
var sink error

func measure(pools [2][]sample, budget time.Duration, limit int) (times [2][]float64) {
	const batch = 256
	var random [batch * 4]byte
	start := time.Now()
	// The first batch warms up and is thrown away.
	for warm, total := false, 0; total < limit && (!warm || time.Since(start) < budget); warm = true {
		rand.Read(random[:])
		shuffle()
		runtime.GC()
		for i := range batch {
			r := binary.LittleEndian.Uint32(random[4*i:])
			class := int(r & 1)
			s := pools[class][int(r>>1)%len(pools[class])]
			if s.load != nil {
				s.load()
			}
			before := time.Now()
			sink = s.run()
			elapsed := time.Since(before)
			if warm {
				times[class] = append(times[class], float64(elapsed))
				total++
			}
		}
	}
	return times
}

func load() string {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return "unknown"
	}
	fields := strings.Fields(string(b))
	return strings.Join(fields[:min(3, len(fields))], " ")
}
