package main

import "testing"

// The statistics are tested on made-up times; nothing here measures anything.
func TestJudge(t *testing.T) {
	make2 := func(shift, scale float64) (times [2][]float64) {
		var x uint32 = 1
		for i := range 20000 {
			x ^= x << 13
			x ^= x >> 17
			x ^= x << 5
			noise := float64(x%1000) - 500
			class := i % 2
			v := 10000 + noise
			if class == 1 {
				v = 10000 + shift + noise*scale
			}
			times[class] = append(times[class], v)
		}
		return times
	}
	for _, c := range []struct {
		name         string
		shift, scale float64
		want         string
	}{
		{"same", 0, 1, "ok"},
		{"slower", 100, 1, "LEAK"},
		{"wider", 0, 1.5, "LEAK"},
	} {
		if r := judge(make2(c.shift, c.scale)); r.verdict() != c.want {
			t.Errorf("%s: %s (|t| = %.1f), want %s", c.name, r.verdict(), r.t, c.want)
		}
	}
	if r := judge([2][]float64{{1, 2}, {3, 4}}); r.verdict() != "too few" {
		t.Errorf("four measurements judged %s", r.verdict())
	}
}
