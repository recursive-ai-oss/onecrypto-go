package main

import (
	"fmt"
	"math"
	"slices"
)

// The thresholds of dudect: above the first a difference is likely, above the
// second it is as good as certain.
const (
	suspect = 4.5
	leak    = 10
)

// enough is the fewest measurements of a class that a test is made on.
const enough = 100

type result struct {
	t          float64 // largest |t| of the tests made
	test       string  // the test that gave it
	n          [2]int
	difference float64 // mean of class 1 less mean of class 0
}

func (r result) verdict() string {
	switch {
	case min(r.n[0], r.n[1]) < enough:
		return "too few"
	case r.t >= leak:
		return "LEAK"
	case r.t >= suspect:
		return "suspect"
	}
	return "ok"
}

// running accumulates a mean and variance (Welford).
type running struct {
	n        int
	mean, m2 float64
}

func (r *running) add(x float64) {
	r.n++
	d := x - r.mean
	r.mean += d / float64(r.n)
	r.m2 += d * (x - r.mean)
}

// welch is Welch's t statistic of two samples.
func welch(a, b running) float64 {
	if a.n < 2 || b.n < 2 {
		return 0
	}
	variance := a.m2/float64(a.n-1)/float64(a.n) + b.m2/float64(b.n-1)/float64(b.n)
	if variance == 0 {
		if a.mean == b.mean {
			return 0
		}
		return math.Inf(1)
	}
	return (b.mean - a.mean) / math.Sqrt(variance)
}

// judge applies the tests of dudect: all measurements; those below each of a
// series of percentiles, which cuts off the long tail that interrupts make; and
// the squared distance from the mean, which shows a difference in spread.
func judge(times [2][]float64) result {
	r := result{n: [2]int{len(times[0]), len(times[1])}, test: "all"}
	pooled := slices.Concat(times[0], times[1])
	if len(pooled) == 0 {
		return r
	}
	slices.Sort(pooled)

	try := func(name string, below float64, value func(class int, x float64) float64) {
		var sides [2]running
		for class := range sides {
			for _, x := range times[class] {
				if x <= below {
					sides[class].add(value(class, x))
				}
			}
		}
		if min(sides[0].n, sides[1].n) < enough {
			return
		}
		if t := math.Abs(welch(sides[0], sides[1])); t > r.t {
			r.t, r.test = t, name
		}
	}
	plain := func(_ int, x float64) float64 { return x }

	var whole [2]running
	for class := range whole {
		for _, x := range times[class] {
			whole[class].add(x)
		}
	}
	r.difference = whole[1].mean - whole[0].mean
	try("all", math.Inf(1), plain)

	const crops = 20
	for i := range crops {
		p := 1 - math.Pow(0.5, 10*float64(i+1)/crops)
		try(fmt.Sprintf("below p%.1f", 100*p), pooled[int(p*float64(len(pooled)-1))], plain)
	}

	// The spread is taken below the 99th percentile, or interrupts decide it.
	below := pooled[int(0.99*float64(len(pooled)-1))]
	var cut [2]running
	for class := range cut {
		for _, x := range times[class] {
			if x <= below {
				cut[class].add(x)
			}
		}
	}
	try("spread", below, func(class int, x float64) float64 {
		d := x - cut[class].mean
		return d * d
	})
	return r
}
