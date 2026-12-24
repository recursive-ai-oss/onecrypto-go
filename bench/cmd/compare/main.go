// Command compare times onecrypto against other libraries, one row at a time,
// with ours and theirs run in turn so that both see the same machine. Run it
// from the bench directory:
//
//	go run ./cmd/compare                      # every row, 6 repetitions
//	go run ./cmd/compare -count 0             # every side once, to check it runs
//	go run ./cmd/compare -bench 'CMS|Age'     # some groups
//	go run ./cmd/compare -tags purego         # both sides without assembly
//
// The ratio is our median time divided by theirs: below 1 we are faster. A row
// whose medians are no further apart than the repetitions of either side are
// among themselves is a tie (see verdict and spread).
package main

import (
	"bytes"
	"cmp"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

const ours = "ours"

type sample struct{ ns, bytes, allocs float64 }

type row struct {
	group, name string
	sides       []string
	samples     map[string][]sample
}

func main() {
	bench := flag.String("bench", ".", "regular expression choosing the benchmark groups")
	count := flag.Int("count", 6, "repetitions; 0 runs every side once and reports that")
	benchtime := flag.String("benchtime", "1s", "time or iterations per side and repetition")
	output := flag.String("o", "", "also write the report to this file")
	raw := flag.String("raw", "", "write the benchmark lines to this file, for benchstat")
	checks := flag.Bool("check", true, "first check that both sides of every row agree")
	tags := flag.String("tags", "", "build tags for both sides, such as purego")
	conditions := flag.String("conditions", "the machine was not reserved: other jobs may have been running",
		"what else the machine was doing, for the report")
	flag.Parse()
	if err := run(*bench, *count, *benchtime, *output, *raw, *tags, *conditions, *checks); err != nil {
		fmt.Fprintln(os.Stderr, "compare:", err)
		os.Exit(1)
	}
}

func run(bench string, count int, benchtime, output, raw, tags, conditions string, checks bool) error {
	dir, err := os.MkdirTemp("", "compare-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	binary := filepath.Join(dir, "bench.test")
	build := exec.Command("go", "test", "-c", "-tags", tags, "-o", binary, ".")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		return fmt.Errorf("building the benchmarks: %w", err)
	}
	if checks {
		if out, err := exec.Command(binary, "-test.run", ".", "-test.timeout", "20m").CombinedOutput(); err != nil {
			return fmt.Errorf("the two sides of a row do not agree, nothing was timed:\n%s", out)
		}
		fmt.Fprintln(os.Stderr, "compare: every row's check passes")
	}

	var lines bytes.Buffer
	started, loadBefore := time.Now(), load()
	// One pass at one iteration finds the rows.
	first, err := measure(binary, bench, "1x", os.Stderr)
	if err != nil {
		return err
	}
	var rows []*row
	index := map[string]*row{}
	for _, m := range first {
		key := m.group + "/" + m.name
		r := index[key]
		if r == nil {
			r = &row{group: m.group, name: m.name, samples: map[string][]sample{}}
			index[key] = r
			rows = append(rows, r)
		}
		r.sides = append(r.sides, m.side)
		if count == 0 {
			r.samples[m.side] = []sample{m.sample}
			fmt.Fprintln(&lines, m.line)
		}
	}
	if len(rows) == 0 {
		return fmt.Errorf("no benchmark matches %q", bench)
	}

	var loads []string
	for repetition := range count {
		for _, r := range rows {
			order := slices.Clone(r.sides)
			// Every other repetition runs the sides the other way round.
			if repetition%2 == 1 {
				slices.Reverse(order)
			}
			for _, s := range order {
				pattern := "^" + regexp.QuoteMeta(r.group) + "$/^" + regexp.QuoteMeta(r.name) + "$/^" + regexp.QuoteMeta(s) + "$"
				got, err := measure(binary, pattern, benchtime, nil)
				if err != nil {
					return err
				}
				if len(got) != 1 {
					return fmt.Errorf("%s gave %d results", pattern, len(got))
				}
				r.samples[s] = append(r.samples[s], got[0].sample)
				fmt.Fprintln(&lines, got[0].line)
			}
		}
		loads = append(loads, load())
		fmt.Fprintf(os.Stderr, "compare: repetition %d of %d done, load %s\n", repetition+1, count, load())
	}

	var report bytes.Buffer
	fmt.Fprintf(&report, "date       %s\n", started.UTC().Format(time.RFC3339))
	fmt.Fprintf(&report, "go         %s %s/%s\n", goVersion(binary), runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(&report, "cpu        %s, %d CPUs, GOMAXPROCS %d\n", cpuModel(), runtime.NumCPU(), runtime.GOMAXPROCS(0))
	fmt.Fprintf(&report, "load       before %s, after %s\n", loadBefore, load())
	if count == 0 {
		fmt.Fprintln(&report, "run        every side once: this shows that the rows run, not how fast they are")
	} else {
		fmt.Fprintf(&report, "method     %d repetitions of %s per side, ours and theirs in turn within each, medians; %s\n",
			count, benchtime, conditions)
		fmt.Fprintf(&report, "           load after each repetition: %s\n", strings.Join(loads, "; "))
	}
	if tags != "" {
		fmt.Fprintf(&report, "build      tags %s, for both sides and the standard library\n", tags)
	}
	fmt.Fprintln(&report, "ratio      ours / theirs; range is that of the ratios of the single repetitions")
	fmt.Fprintf(&report, "spread     %s\n", spreadRule)
	fmt.Fprintf(&report, "verdict    %s\n", verdictRule)
	fmt.Fprintln(&report)
	write(&report, rows)
	os.Stdout.Write(report.Bytes())
	if output != "" {
		if err := os.WriteFile(output, report.Bytes(), 0o644); err != nil {
			return err
		}
	}
	if raw != "" {
		return os.WriteFile(raw, lines.Bytes(), 0o644)
	}
	return nil
}

func write(w io.Writer, rows []*row) {
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "row\tagainst\tours\tspread\ttheirs\tspread\tratio\trange\tverdict\tours B/op\ttheirs B/op\tours allocs\ttheirs allocs")
	for _, r := range rows {
		mine := r.samples[ours]
		for _, s := range r.sides {
			if s == ours || len(mine) == 0 {
				continue
			}
			theirs := r.samples[s]
			ratios := make([]float64, min(len(mine), len(theirs)))
			for i := range ratios {
				ratios[i] = mine[i].ns / theirs[i].ns
			}
			a, b := median(mine), median(theirs)
			fmt.Fprintf(table, "%s/%s\t%s\t%s\t%.0f%%\t%s\t%.0f%%\t%.2f\t%.2f-%.2f\t%s\t%.0f\t%.0f\t%.0f\t%.0f\n",
				r.group[len("Benchmark"):], r.name, s, duration(a.ns), 100*spread(mine)/a.ns, duration(b.ns), 100*spread(theirs)/b.ns,
				a.ns/b.ns, slices.Min(ratios), slices.Max(ratios), verdict(mine, theirs), a.bytes, b.bytes, a.allocs, b.allocs)
		}
	}
	table.Flush()
}

const (
	spreadRule  = "of one side, the width of its repetitions' times without the one furthest from their median; in % of the median"
	verdictRule = "tie if the two medians differ by no more than the larger spread, or a side ran fewer than 3 times; else ours is faster or slower"
)

// spread is the width of the times of one side after leaving out the one
// furthest from their median, so that one disturbed run does not decide.
func spread(samples []sample) float64 {
	middle := median(samples).ns
	values := make([]float64, len(samples))
	for i, s := range samples {
		values[i] = s.ns
	}
	slices.SortFunc(values, func(a, b float64) int { return cmp.Compare(math.Abs(a-middle), math.Abs(b-middle)) })
	if len(values) > 2 {
		values = values[:len(values)-1]
	}
	return slices.Max(values) - slices.Min(values)
}

// verdict says how our times stand against theirs, by verdictRule.
func verdict(mine, theirs []sample) string {
	gap := median(mine).ns - median(theirs).ns
	switch {
	case min(len(mine), len(theirs)) < 3 || math.Abs(gap) <= max(spread(mine), spread(theirs)):
		return "tie"
	case gap < 0:
		return "faster"
	}
	return "slower"
}

// median takes each figure's median on its own.
func median(samples []sample) sample {
	of := func(pick func(sample) float64) float64 {
		values := make([]float64, len(samples))
		for i, s := range samples {
			values[i] = pick(s)
		}
		slices.SortFunc(values, cmp.Compare[float64])
		n := len(values)
		return (values[(n-1)/2] + values[n/2]) / 2
	}
	return sample{
		of(func(s sample) float64 { return s.ns }),
		of(func(s sample) float64 { return s.bytes }),
		of(func(s sample) float64 { return s.allocs }),
	}
}

func duration(ns float64) string {
	switch {
	case ns >= 1e9:
		return fmt.Sprintf("%.2f s", ns/1e9)
	case ns >= 1e6:
		return fmt.Sprintf("%.2f ms", ns/1e6)
	case ns >= 1e3:
		return fmt.Sprintf("%.2f us", ns/1e3)
	}
	return fmt.Sprintf("%.1f ns", ns)
}

type measurement struct {
	group, name, side, line string
	sample                  sample
}

var procsSuffix = regexp.MustCompile(`-\d+$`)

// measure runs the benchmarks that match pattern and reads their results.
func measure(binary, pattern, benchtime string, progress io.Writer) ([]measurement, error) {
	command := exec.Command(binary, "-test.run", "^$", "-test.bench", pattern, "-test.benchtime", benchtime,
		"-test.benchmem", "-test.timeout", "60m")
	var out bytes.Buffer
	command.Stdout, command.Stderr = &out, &out
	if progress != nil {
		command.Stdout = io.MultiWriter(&out, progress)
		command.Stderr = command.Stdout
	}
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w\n%s", pattern, err, out.String())
	}
	var result []measurement
	for line := range strings.Lines(out.String()) {
		fields := strings.Fields(line)
		if len(fields) < 4 || !strings.HasPrefix(fields[0], "Benchmark") {
			continue
		}
		parts := strings.Split(fields[0], "/")
		if len(parts) != 3 {
			continue
		}
		m := measurement{group: parts[0], name: parts[1], side: procsSuffix.ReplaceAllString(parts[2], ""), line: strings.TrimSpace(line)}
		for i := 2; i+1 < len(fields); i += 2 {
			value, err := strconv.ParseFloat(fields[i], 64)
			if err != nil {
				return nil, fmt.Errorf("reading %q: %w", line, err)
			}
			switch fields[i+1] {
			case "ns/op":
				m.sample.ns = value
			case "B/op":
				m.sample.bytes = value
			case "allocs/op":
				m.sample.allocs = value
			}
		}
		result = append(result, m)
	}
	return result, nil
}

func goVersion(binary string) string {
	out, err := exec.Command("go", "version", binary).Output()
	if err != nil {
		return runtime.Version()
	}
	fields := strings.Fields(string(out))
	return fields[len(fields)-1]
}

func cpuModel() string {
	info, err := os.ReadFile("/proc/cpuinfo")
	if err == nil {
		for line := range strings.Lines(string(info)) {
			if name, value, found := strings.Cut(line, ":"); found && strings.TrimSpace(name) == "model name" {
				return strings.TrimSpace(value)
			}
		}
	}
	return "unknown"
}

func load() string {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return "unknown"
	}
	fields := strings.Fields(string(b))
	return strings.Join(fields[:min(3, len(fields))], " ")
}
