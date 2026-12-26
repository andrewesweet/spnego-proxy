// Command lab runs the port-comparison lab.
package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

type subcommand func([]string) int

var subcommands = map[string]subcommand{}

func register(name string, fn subcommand) {
	subcommands[name] = fn
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage()
		return 0
	}
	fn, ok := subcommands[args[0]]
	if !ok {
		fmt.Fprintf(os.Stderr, "lab: unknown command %q\n", args[0])
		usage()
		return 2
	}
	if code, done := isolate(args); done {
		return code
	}
	return fn(args[1:])
}

func usage() {
	names := make([]string, 0, len(subcommands))
	for name := range subcommands {
		names = append(names, name)
	}
	sort.Strings(names)
	fmt.Fprintf(os.Stderr, "usage: lab <command> [flags]\ncommands: %s\n", strings.Join(names, ", "))
}
