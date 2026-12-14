// Command upgradestub stands in for tg and tg-proxy in the tg upgrade flow
// tests. It prints the version line that the upgrade smoke test reads, as
// "tg version" and "tg-proxy -version" do, and nothing else. Name and
// Version are set with -ldflags -X.
package main

import (
	"fmt"
	"os"
)

var (
	Name    = "tg"
	Version = "0.0.0"
)

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "version" || os.Args[1] == "-version") {
		fmt.Printf("%s %s (commit test, built test)\n", Name, Version)
		return
	}
	fmt.Fprintf(os.Stderr, "%s: test stub\n", Name)
	os.Exit(2)
}
