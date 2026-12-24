package main

import "testing"

func TestVerdict(t *testing.T) {
	times := func(ns ...float64) (s []sample) {
		for _, v := range ns {
			s = append(s, sample{ns: v})
		}
		return s
	}
	for _, c := range []struct {
		name         string
		mine, theirs []sample
		want         string
	}{
		{"clearly less", times(10, 11, 10, 11, 10), times(20, 21, 20, 21, 20), "faster"},
		{"clearly more", times(20, 21, 20), times(10, 11, 10), "slower"},
		{"gap within the spread", times(10, 13, 11, 12, 10), times(12, 13, 12, 13, 12), "tie"},
		{"one disturbed run", times(10, 10, 10, 10, 90), times(20, 20, 20, 20, 20), "faster"},
		{"one disturbed run of three", times(20, 90, 20), times(10, 10, 10), "slower"},
		{"two disturbed runs", times(10, 10, 10, 90, 90), times(20, 20, 20, 20, 20), "tie"},
		{"too few runs", times(10, 10), times(20, 20), "tie"},
	} {
		if got := verdict(c.mine, c.theirs); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}
